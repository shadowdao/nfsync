package build

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/source/file"
	"github.com/shadowdao/nfsync/internal/source/httpsrc"
	"github.com/shadowdao/nfsync/internal/source/s3src"
)

// OpenUploader returns the uploader for dest: file:///path (or a plain
// directory path), s3://bucket/prefix/, http(s)://host/path/ (HTTP PUT), or
// consul://host:port/prefix/ (consul+https://; Consul KV).
func OpenUploader(ctx context.Context, dest string, o SourceOptions) (Uploader, error) {
	lower := strings.ToLower(dest)
	switch {
	case config.IsConsulURL(lower):
		return NewConsulUploader(dest, o)
	case strings.HasPrefix(lower, "s3://"):
		return NewS3Uploader(ctx, dest, o)
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return NewHTTPUploader(dest, o)
	case strings.HasPrefix(lower, "file://"):
		u, err := url.Parse(dest)
		if err != nil {
			return nil, fmt.Errorf("bad URL %q: %v", dest, err)
		}
		if (u.Host != "" && u.Host != "localhost") || u.Path == "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("file URL %q must have the form file:///path", dest)
		}
		return &FileUploader{Dir: u.Path}, nil
	case strings.Contains(dest, "://"):
		return nil, fmt.Errorf("destination %q: scheme must be file, s3, http, https, consul or consul+https", dest)
	case dest == "":
		return nil, errors.New("empty destination")
	}
	return &FileUploader{Dir: dest}, nil
}

// ---------------------------------------------------------------------------
// file

// FileUploader writes into a local directory, each file through a temporary
// file in the destination directory and a rename, so readers (agents with a
// file source) never see a partial file.
type FileUploader struct {
	Dir string
}

// Location implements Uploader.
func (f *FileUploader) Location() string { return "file://" + filepath.ToSlash(f.Dir) + "/" }

func (f *FileUploader) full(p string) (string, error) {
	rel, err := file.CleanRel(p)
	if err != nil {
		return "", err
	}
	return filepath.Join(f.Dir, filepath.FromSlash(rel)), nil
}

// Same implements Uploader by comparing bytes.
func (f *FileUploader) Same(_ context.Context, p string, data []byte) (bool, error) {
	full, err := f.full(p)
	if err != nil {
		return false, err
	}
	old, err := os.ReadFile(full)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return bytes.Equal(old, data), nil
}

// Put implements Uploader.
func (f *FileUploader) Put(_ context.Context, p string, data []byte, _ ObjectKind) error {
	full, err := f.full(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(full, data)
}

// ---------------------------------------------------------------------------
// s3

// S3Uploader writes objects with PutObject (atomic per object), using the
// same client settings as the agent's s3 source.
type S3Uploader struct {
	client *s3.Client
	bucket string
	prefix string
}

// NewS3Uploader returns an uploader for "s3://bucket/prefix/". Credentials
// come from the AWS SDK default chain.
func NewS3Uploader(ctx context.Context, dest string, o SourceOptions) (*S3Uploader, error) {
	appID := o.UserAgent
	if appID == "" {
		appID = "nfsync"
	}
	src, err := s3src.New(ctx, dest, s3src.Options{Region: o.Region, Endpoint: o.Endpoint, PathStyle: o.PathStyle,
		Profile: o.Profile, Timeout: o.Timeout, AppID: strings.NewReplacer("/", "-", " ", "-").Replace(appID)})
	if err != nil {
		return nil, err
	}
	return &S3Uploader{client: src.Client(), bucket: src.Bucket(), prefix: src.Prefix()}, nil
}

// Location implements Uploader.
func (s *S3Uploader) Location() string { return "s3://" + s.bucket + "/" + s.prefix }

// whenRequired disables the SDK's default extra request checksums, which
// some S3-compatible services reject; integrity is covered by the signature
// and list hashes, and Content-MD5 style checks by S3 itself.
func whenRequired(o *s3.Options) {
	o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
}

// Same implements Uploader with HeadObject (404 or 403, e.g. without
// s3:ListBucket, mean "upload it"): same size and an ETag equal to
// the MD5 of data (true for single-part uploads without SSE-KMS). Anything
// else counts as different, and the object is simply uploaded again.
func (s *S3Uploader) Same(ctx context.Context, p string, data []byte) (bool, error) {
	rel, err := file.CleanRel(p)
	if err != nil {
		return false, err
	}
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + rel)})
	if err != nil {
		var re *awshttp.ResponseError
		if errors.As(err, &re) && (re.HTTPStatusCode() == http.StatusNotFound || re.HTTPStatusCode() == http.StatusForbidden) {
			return false, nil
		}
		return false, err
	}
	if aws.ToInt64(out.ContentLength) != int64(len(data)) {
		return false, nil
	}
	sum := md5.Sum(data)
	return strings.Trim(aws.ToString(out.ETag), `"`) == hex.EncodeToString(sum[:]), nil
}

// Put implements Uploader.
func (s *S3Uploader) Put(ctx context.Context, p string, data []byte, kind ObjectKind) error {
	rel, err := file.CleanRel(p)
	if err != nil {
		return err
	}
	_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(s.prefix + rel),
		Body:          bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))),
		ContentType:   aws.String(kind.ContentType()),
		CacheControl:  aws.String(kind.CacheControl()),
	}, whenRequired)
	return err
}

// ---------------------------------------------------------------------------
// http

// HTTPUploader writes objects with HTTP PUT (WebDAV-style). Credentials in
// the URL (https://user:pass@host/...) are sent as basic auth. When a PUT
// answers 409 Conflict (missing parent collection), the parent collections
// are created with MKCOL and the PUT is retried.
type HTTPUploader struct {
	base   *url.URL
	client *http.Client
	ua     string
}

// NewHTTPUploader returns an uploader for an http(s) base URL.
func NewHTTPUploader(dest string, o SourceOptions) (*HTTPUploader, error) {
	u, err := url.Parse(dest)
	if err != nil {
		return nil, fmt.Errorf("bad URL %q: %v", dest, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("URL %q must be http(s)://host/path/ without query or fragment", dest)
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	t := o.Timeout
	if t <= 0 {
		t = 30 * time.Second
	}
	ua := o.UserAgent
	if ua == "" {
		ua = "nfsync"
	}
	// No https -> http redirects: the basic-auth credentials would follow
	// in clear text to the same host.
	return &HTTPUploader{base: u, client: &http.Client{Timeout: t, CheckRedirect: httpsrc.CheckRedirect}, ua: ua}, nil
}

// Location implements Uploader (without credentials).
func (h *HTTPUploader) Location() string { return h.base.Redacted() }

func (h *HTTPUploader) request(ctx context.Context, method, rel string, body []byte) (*http.Response, error) {
	u := h.base.ResolveReference(&url.URL{Path: rel})
	u.User = nil
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", h.ua)
	if h.base.User != nil {
		pw, _ := h.base.User.Password()
		req.SetBasicAuth(h.base.User.Username(), pw)
	}
	return h.client.Do(req)
}

// Same implements Uploader by downloading the object and comparing bytes.
func (h *HTTPUploader) Same(ctx context.Context, p string, data []byte) (bool, error) {
	rel, err := file.CleanRel(p)
	if err != nil {
		return false, err
	}
	resp, err := h.request(ctx, http.MethodGet, rel, nil)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}
	got, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(data))+1))
	if err != nil {
		return false, nil
	}
	return bytes.Equal(got, data), nil
}

// Put implements Uploader.
func (h *HTTPUploader) Put(ctx context.Context, p string, data []byte, kind ObjectKind) error {
	rel, err := file.CleanRel(p)
	if err != nil {
		return err
	}
	status, err := h.put(ctx, rel, data, kind)
	if err != nil {
		return err
	}
	if status == http.StatusConflict {
		if err := h.mkcolParents(ctx, rel); err != nil {
			return err
		}
		if status, err = h.put(ctx, rel, data, kind); err != nil {
			return err
		}
	}
	if status < 200 || status > 299 {
		return fmt.Errorf("PUT %s: HTTP %d", h.base.ResolveReference(&url.URL{Path: rel}).Redacted(), status)
	}
	return nil
}

func (h *HTTPUploader) put(ctx context.Context, rel string, data []byte, kind ObjectKind) (int, error) {
	u := h.base.ResolveReference(&url.URL{Path: rel})
	u.User = nil
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", h.ua)
	req.Header.Set("Content-Type", kind.ContentType())
	req.Header.Set("Cache-Control", kind.CacheControl())
	if h.base.User != nil {
		pw, _ := h.base.User.Password()
		req.SetBasicAuth(h.base.User.Username(), pw)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return resp.StatusCode, nil
}

// mkcolParents creates the parent collections of rel ("lists/" for
// "lists/x.txt"), ignoring "already exists" answers.
func (h *HTTPUploader) mkcolParents(ctx context.Context, rel string) error {
	dir := path.Dir(rel)
	if dir == "." {
		return nil
	}
	parts := strings.Split(dir, "/")
	for i := range parts {
		resp, err := h.request(ctx, "MKCOL", strings.Join(parts[:i+1], "/")+"/", nil)
		if err != nil {
			return err
		}
		resp.Body.Close()
		// 201 Created; 405 Method Not Allowed means it already exists.
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode/100 != 2 {
			return fmt.Errorf("MKCOL %s: HTTP %d", strings.Join(parts[:i+1], "/")+"/", resp.StatusCode)
		}
	}
	return nil
}
