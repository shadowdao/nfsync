package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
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
	case SourceConsul:
		if _, _, err := ParseConsulURL(s.URL); err != nil {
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

// Consul URL schemes: plain HTTP and HTTPS. The default ports are the
// Consul agent's HTTP (8500) and HTTPS (8501) ports.
const (
	ConsulScheme      = "consul"
	ConsulHTTPSScheme = "consul+https"
)

// consulDCRE matches Consul datacenter names.
var consulDCRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// ParseConsulURL splits "consul://host[:port]/key/prefix/" (HTTP) or
// "consul+https://host[:port]/key/prefix/" (HTTPS) into the HTTP(S) base URL
// of the Consul agent ("http://host:8500") and the KV key prefix. The port
// defaults to 8500 (consul://) or 8501 (consul+https://). The prefix is
// either empty or ends in "/"; it never starts with "/" and has no empty,
// "." or ".." segments.
func ParseConsulURL(raw string) (base, prefix string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("invalid URL %q: %v", raw, err)
	}
	var scheme, port string
	switch strings.ToLower(u.Scheme) {
	case ConsulScheme:
		scheme, port = "http", "8500"
	case ConsulHTTPSScheme:
		scheme, port = "https", "8501"
	default:
		return "", "", fmt.Errorf("URL %q must start with consul:// or consul+https://", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Hostname() == "" {
		return "", "", fmt.Errorf("URL %q must have the form consul://host[:port]/key/prefix/", raw)
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", "", fmt.Errorf("URL %q: invalid port %q", raw, p)
		}
		port = p
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	base = scheme + "://" + host + ":" + port
	p := strings.TrimPrefix(u.Path, "/")
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return base, "", nil
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", fmt.Errorf("URL %q: invalid key prefix %q", raw, u.Path)
		}
	}
	return base, p + "/", nil
}

// IsConsulURL reports whether raw starts with consul:// or consul+https://.
func IsConsulURL(raw string) bool {
	l := strings.ToLower(raw)
	return strings.HasPrefix(l, ConsulScheme+"://") || strings.HasPrefix(l, ConsulHTTPSScheme+"://")
}

// validateConsulSettings checks source.consul, and that it is only set for
// source.type "consul".
func validateConsulSettings(s *SourceConfig, errs *Errors) {
	c := s.Consul
	if s.Type != SourceConsul {
		if c != (ConsulSourceConfig{}) {
			errs.addf("source.consul", nil, "only valid for source.type %q", SourceConsul)
		}
		return
	}
	if c.TokenFile != "" && strings.TrimSpace(c.TokenFile) != c.TokenFile {
		errs.addf("source.consul.token_file", nil, "invalid path %q", c.TokenFile)
	}
	if c.CAFile != "" {
		if strings.TrimSpace(c.CAFile) != c.CAFile {
			errs.addf("source.consul.ca_file", nil, "invalid path %q", c.CAFile)
		} else if !strings.HasPrefix(strings.ToLower(s.URL), ConsulHTTPSScheme+"://") {
			errs.add("source.consul.ca_file", "needs an HTTPS source URL (consul+https://host:8501/prefix/)", nil)
		}
	}
	if c.Datacenter != "" && !consulDCRE.MatchString(c.Datacenter) {
		errs.addf("source.consul.datacenter", nil, "invalid datacenter name %q", c.Datacenter)
	}
}
