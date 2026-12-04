package sigv4

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// AudienceHeader is signed into a caller-identity request. Whoever sends
// the request must send this header with the value the signer chose, or
// AWS refuses the signature. That ties a signed request to one receiver:
// a request signed for one service is useless at another.
const AudienceHeader = "X-Seamline-Audience"

// STSHost is the regional address a caller-identity request is signed for.
func STSHost(region string) string { return "sts." + region + ".amazonaws.com" }

// PresignCallerIdentity returns a URL that asks AWS who signed it (STS
// GetCallerIdentity). The holder learns the signer's identity and nothing
// else, and the URL grants no access to anything. A service that receives
// it, sends it to AWS with the audience header, and reads the answer has
// proof of which role the sender runs as, with no shared secret.
func PresignCallerIdentity(c Credentials, region, audience string, now time.Time, expires time.Duration) (string, error) {
	switch {
	case c.AccessKeyID == "" || c.SecretAccessKey == "":
		return "", errors.New("presign: no AWS credentials")
	case region == "":
		return "", errors.New("presign: region is required")
	case audience == "" || strings.TrimSpace(audience) != audience || strings.ContainsAny(audience, "\r\n"):
		return "", errors.New("presign: audience must be non-empty, on one line, with no surrounding space")
	case expires < time.Second || expires > 15*time.Minute:
		return "", errors.New("presign: expiry must be between one second and fifteen minutes")
	}
	host := STSHost(region)
	now = now.UTC()
	date, stamp := now.Format("20060102"), now.Format("20060102T150405Z")
	scope := date + "/" + region + "/sts/aws4_request"
	signed := "host;" + strings.ToLower(AudienceHeader)
	q := map[string]string{
		"Action":              "GetCallerIdentity",
		"Version":             "2011-06-15",
		"X-Amz-Algorithm":     "AWS4-HMAC-SHA256",
		"X-Amz-Credential":    c.AccessKeyID + "/" + scope,
		"X-Amz-Date":          stamp,
		"X-Amz-Expires":       fmt.Sprintf("%d", int(expires.Seconds())),
		"X-Amz-SignedHeaders": signed,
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
	query := strings.Join(parts, "&")

	empty := sha256.Sum256(nil)
	headers := "host:" + host + "\n" + strings.ToLower(AudienceHeader) + ":" + audience + "\n"
	canonical := strings.Join([]string{"GET", "/", query, headers, signed, hex.EncodeToString(empty[:])}, "\n")
	hash := sha256.Sum256([]byte(canonical))
	toSign := strings.Join([]string{"AWS4-HMAC-SHA256", stamp, scope, hex.EncodeToString(hash[:])}, "\n")

	k := mac([]byte("AWS4"+c.SecretAccessKey), date)
	k = mac(k, region)
	k = mac(k, "sts")
	k = mac(k, "aws4_request")
	sig := hex.EncodeToString(mac(k, toSign))
	return "https://" + host + "/?" + query + "&X-Amz-Signature=" + sig, nil
}
