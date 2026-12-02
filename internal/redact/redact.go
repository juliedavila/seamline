// Package redact removes secrets and personal data from text before it
// leaves the harness, for example in what an agent plugin shows a model.
//
// It is a filter of known shapes, not a guarantee. It catches credentials
// and identifiers that look like what they are; it cannot know that a
// free-text field holds something sensitive. Use it with pre-production
// data, and decide per app whether an agent may run at all.
package redact

import (
	"fmt"
	"regexp"
	"strings"
)

type rule struct {
	kind string
	re   *regexp.Regexp
	// keep, when set, decides whether a match is really of this kind.
	keep func(string) bool
	// group is the submatch to replace; 0 replaces the whole match.
	group int
}

var rules = []rule{
	{kind: "private-key", re: regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|\z)`)},
	{kind: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)},
	{kind: "credential", re: regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/=-]{12,})`), group: 1},
	{kind: "aws-key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{kind: "api-key", re: regexp.MustCompile(`\b(?:sk|pk|rk|ghp|gho|ghs|ghu|github_pat|xox[abprs])[-_][A-Za-z0-9_-]{16,}`)},
	// A sensitive field name followed by its value, in JSON, a query
	// string or a header.
	{kind: "secret", group: 1, re: regexp.MustCompile(
		`(?i)["']?[A-Za-z0-9_.-]*(?:passw(?:or)?d|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|session[_-]?id|cookie|credential|ssn|cvv|card[_-]?number|iban|account[_-]?number)[A-Za-z0-9_.-]*["']?\s*[:=]\s*["']?([^"'\s,;&}{\]\[]{3,})`)},
	// The password in a URL such as postgres://user:password@host/db.
	{kind: "url-password", group: 1, re: regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@"']+:([^@\s/"']+)@`)},
	{kind: "email", re: regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)},
	{kind: "ssn", re: regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)},
	{kind: "card", re: regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), keep: luhn},
}

// Text returns s with everything that matches a known shape replaced by a
// marker such as [redacted:email].
func Text(s string) string {
	for _, r := range rules {
		r := r
		s = r.re.ReplaceAllStringFunc(s, func(m string) string {
			if r.keep != nil && !r.keep(m) {
				return m
			}
			marker := "[redacted:" + r.kind + "]"
			if r.group == 0 {
				return marker
			}
			sub := r.re.FindStringSubmatchIndex(m)
			if sub == nil || sub[2*r.group] < 0 {
				return m
			}
			value := m[sub[2*r.group]:sub[2*r.group+1]]
			if strings.HasPrefix(value, "[redacted:") {
				return m // an earlier rule already dealt with it
			}
			return m[:sub[2*r.group]] + marker + m[sub[2*r.group+1]:]
		})
	}
	return s
}

// Capped redacts s and then limits it to max bytes, saying how much was
// left out. Redaction comes first, so a cut can never expose half a secret
// that the full text would have hidden.
func Capped(s string, max int) string {
	s = Text(s)
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && cut < len(s) && s[cut]&0xC0 == 0x80 {
		cut-- // do not split a UTF-8 character
	}
	return s[:cut] + fmt.Sprintf("\n[truncated %d bytes]", len(s)-cut)
}

// luhn reports whether the digits in s pass the Luhn check, which real
// card numbers do and most other long numbers do not.
func luhn(s string) bool {
	sum, n, double := 0, 0, false
	for i := len(s) - 1; i >= 0; i-- {
		c := s[i]
		if c < '0' || c > '9' {
			continue
		}
		d := int(c - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
		n++
	}
	return n >= 13 && n <= 19 && sum%10 == 0
}
