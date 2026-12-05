// Package sigv4 makes presigned Amazon S3 URLs (AWS Signature Version 4,
// query-string form). It is the only AWS request signing Seamline does
// itself; everything else goes through the AWS CLI.
//
// A presigned URL lets its holder do one thing to one object until it
// expires, with no AWS credentials. That is how a plugin task on AWS gets
// its job file and hands back its output while holding no role at all.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Credentials are AWS credentials. SessionToken is empty for long-lived keys.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// S3 describes where objects live.
type S3 struct {
	Region string
	Bucket string
	// Endpoint overrides the address, with the bucket in the path. Empty
	// means https://BUCKET.s3.REGION.amazonaws.com. For tests.
	Endpoint string
}

// MaxExpiry is the longest lifetime S3 accepts for a presigned URL.
const MaxExpiry = 7 * 24 * time.Hour

// Presign returns a URL that permits one method (GET or PUT) on one object
// key for the given time.
func Presign(c Credentials, s S3, method, key string, now time.Time, expires time.Duration) (string, error) {
	if err := checkPresign(c, s, method, key, expires); err != nil {
		return "", err
	}
	scheme, host, path, err := objectAddress(s, key)
	if err != nil {
		return "", err
	}

	now = now.UTC()
	date, stamp := now.Format("20060102"), now.Format("20060102T150405Z")
	scope := date + "/" + s.Region + "/s3/aws4_request"
	query := presignQuery(c, scope, stamp, expires)

	canonical := strings.Join([]string{method, path, query, "host:" + host + "\n", "host", "UNSIGNED-PAYLOAD"}, "\n")
	hash := sha256.Sum256([]byte(canonical))
	toSign := strings.Join([]string{"AWS4-HMAC-SHA256", stamp, scope, hex.EncodeToString(hash[:])}, "\n")

	k := mac([]byte("AWS4"+c.SecretAccessKey), date)
	k = mac(k, s.Region)
	k = mac(k, "s3")
	k = mac(k, "aws4_request")
	sig := hex.EncodeToString(mac(k, toSign))
	return scheme + "://" + host + path + "?" + query + "&X-Amz-Signature=" + sig, nil
}

// checkPresign reports the first problem with what Presign was asked to sign.
func checkPresign(c Credentials, s S3, method, key string, expires time.Duration) error {
	switch {
	case c.AccessKeyID == "" || c.SecretAccessKey == "":
		return errors.New("presign: no AWS credentials")
	case s.Region == "" || s.Bucket == "":
		return errors.New("presign: region and bucket are required")
	case method != "GET" && method != "PUT":
		return errors.New("presign: only GET and PUT are supported")
	case key == "" || strings.HasPrefix(key, "/"):
		return errors.New("presign: object key must be non-empty and not start with /")
	case expires < time.Second || expires > MaxExpiry:
		return errors.New("presign: expiry must be between one second and seven days")
	}
	return nil
}

// objectAddress returns the scheme, host and encoded path of an object.
func objectAddress(s S3, key string) (scheme, host, path string, err error) {
	scheme, host, path = "https", s.Bucket+".s3."+s.Region+".amazonaws.com", "/"+encodePath(key)
	if s.Region == "us-east-1" && s.Endpoint == "" {
		host = s.Bucket + ".s3.amazonaws.com"
	}
	if s.Endpoint != "" {
		u, err := url.Parse(s.Endpoint)
		if err != nil || u.Host == "" {
			return "", "", "", errors.New("presign: endpoint is not a URL")
		}
		scheme, host, path = u.Scheme, u.Host, "/"+encodePath(s.Bucket)+"/"+encodePath(key)
	}
	return scheme, host, path, nil
}

// presignQuery returns the signing parameters as a canonical query string:
// sorted by name and percent-encoded.
func presignQuery(c Credentials, scope, stamp string, expires time.Duration) string {
	q := map[string]string{
		"X-Amz-Algorithm":     "AWS4-HMAC-SHA256",
		"X-Amz-Credential":    c.AccessKeyID + "/" + scope,
		"X-Amz-Date":          stamp,
		"X-Amz-Expires":       fmt.Sprintf("%d", int(expires.Seconds())),
		"X-Amz-SignedHeaders": "host",
	}
	if c.SessionToken != "" {
		q["X-Amz-Security-Token"] = c.SessionToken
	}
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, k := range names {
		parts = append(parts, encode(k)+"="+encode(q[k]))
	}
	return strings.Join(parts, "&")
}

func mac(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// encode is RFC 3986 percent-encoding as SigV4 requires: everything but
// unreserved characters, with upper-case hex.
func encode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// encodePath encodes each segment and keeps the slashes.
func encodePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = encode(s)
	}
	return strings.Join(segs, "/")
}
