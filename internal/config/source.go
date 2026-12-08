package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	// S3 bucket names: 3-63 characters, lowercase letters, digits, dots and
	// hyphens, starting and ending with a letter or digit. (AWS, R2 and MinIO
	// share these rules.)
	s3BucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	s3RegionRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
)

// ParseS3URL splits "s3://bucket/prefix/" into the bucket and the key
// prefix. The prefix is either empty or ends in "/"; it never starts with
// "/" and has no empty, "." or ".." segments.
func ParseS3URL(raw string) (bucket, prefix string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("invalid URL %q: %v", raw, err)
	}
	if u.Scheme != "s3" {
		return "", "", fmt.Errorf("URL %q must start with s3://", raw)
	}
	if u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", "", fmt.Errorf("URL %q must have the form s3://bucket/prefix/", raw)
	}
	bucket = u.Host
	if !s3BucketRE.MatchString(bucket) || strings.Contains(bucket, "..") {
		return "", "", fmt.Errorf("URL %q: invalid bucket name %q", raw, bucket)
	}
	p := strings.TrimPrefix(u.Path, "/")
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return bucket, "", nil
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", fmt.Errorf("URL %q: invalid key prefix %q", raw, u.Path)
		}
	}
	return bucket, p + "/", nil
}

// ValidateHTTPBaseURL checks an http(s) base URL: absolute, with a host, no
// query or fragment.
func ValidateHTTPBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %v", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("URL %q must be http or https", raw)
	}
	if u.Host == "" {
		return fmt.Errorf("URL %q has no host", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("URL %q must not have a query or fragment", raw)
	}
	return nil
}

// validateSourceURL checks source.url against source.type.
func validateSourceURL(s *SourceConfig, errs *Errors) {
	switch s.Type {
	case SourceHTTP:
		if err := ValidateHTTPBaseURL(s.URL); err != nil {
			errs.add("source.url", err.Error(), nil)
		}
	case SourceS3:
		if _, _, err := ParseS3URL(s.URL); err != nil {
			errs.add("source.url", err.Error(), nil)
		}
	}
}

// validateS3Settings checks the s3-only source fields, and that they are not
// set for other source types (where they would be silently ignored).
func validateS3Settings(s *SourceConfig, errs *Errors) {
	if s.Type != SourceS3 {
		for _, f := range []struct {
			name string
			set  bool
		}{
			{"region", s.Region != ""},
			{"endpoint", s.Endpoint != ""},
			{"path_style", s.PathStyle},
			{"profile", s.Profile != ""},
		} {
			if f.set {
				errs.addf("source."+f.name, nil, "only valid for source.type %q", SourceS3)
			}
		}
		return
	}
	if s.Region != "" && !s3RegionRE.MatchString(s.Region) {
		errs.addf("source.region", nil, "invalid region %q", s.Region)
	}
	if s.Endpoint != "" {
		if err := ValidateHTTPBaseURL(s.Endpoint); err != nil {
			errs.add("source.endpoint", err.Error(), nil)
		}
	}
	if s.Profile != "" && strings.TrimSpace(s.Profile) != s.Profile {
		errs.addf("source.profile", nil, "invalid profile name %q", s.Profile)
	}
}
