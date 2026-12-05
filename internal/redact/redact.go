// Package redact removes secrets and personal data from text before it
// leaves the harness, for example in what an agent plugin shows a model.
//
// It is a filter of known shapes, not a guarantee. It catches credentials
// and identifiers that look like what they are; it cannot know that a
// free-text field holds something sensitive. Use it with pre-production
// data, and decide per app whether an agent may run at all.
package redact

import (
	"bytes"
	"encoding/json"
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

// sensitiveName matches a field name that says its value is sensitive, up to
// and including the separator before the value.
const sensitiveName = `(?i)["']?[A-Za-z0-9_.-]*(?:passw(?:or)?d|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|session[_-]?id|cookie|credential|ssn|cvv|card[_-]?number|iban|account[_-]?number)[A-Za-z0-9_.-]*["']?\s*[:=]\s*`

var rules = []rule{
	{kind: "private-key", re: regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|\z)`)},
	{kind: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)},
	{kind: "credential", re: regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/=-]{12,})`), group: 1},
	{kind: "aws-key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{kind: "api-key", re: regexp.MustCompile(`\b(?:sk|pk|rk|ghp|gho|ghs|ghu|github_pat|xox[abprs])[-_][A-Za-z0-9_-]{16,}`)},
	// A sensitive field name followed by a value in quotes. The value runs to
	// the closing quote, so a secret with spaces in it goes whole.
	{kind: "secret", group: 1, re: regexp.MustCompile(sensitiveName + `"((?:[^"\\\n]|\\.){3,})"`)},
	{kind: "secret", group: 1, re: regexp.MustCompile(sensitiveName + `'([^'\n]{3,})'`)},
	// A sensitive field name followed by its value, in JSON, a query
	// string or a header. Without quotes the value ends at the first space.
	// A scheme word such as Bearer is not the value: the value follows it.
	{kind: "secret", group: 1, re: regexp.MustCompile(
		sensitiveName + `["']?(?:(?:bearer|basic)\s+)?([^"'\s,;&}{\]\[]{3,})`)},
	// The password in a URL such as postgres://user:password@host/db.
	{kind: "url-password", group: 1, re: regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@"']+:([^@\s/"']+)@`)},
	{kind: "email", re: regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)},
	{kind: "ssn", re: regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)},
	{kind: "card", re: regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), keep: luhn},
}

// marker matches a value that is a redaction marker and nothing else. A
// value that merely starts with marker text is still a secret: treating it
// as already redacted would let anyone switch redaction off by prefixing.
var marker = regexp.MustCompile(`^\[redacted:[a-z-]+\]$`)

// Text returns s with everything that matches a known shape replaced by a
// marker such as [redacted:email].
func Text(s string) string {
	for _, r := range rules {

		s = r.re.ReplaceAllStringFunc(s, func(m string) string {
			if r.keep != nil && !r.keep(m) {
				return m
			}
			mark := "[redacted:" + r.kind + "]"
			if r.group == 0 {
				return mark
			}
			sub := r.re.FindStringSubmatchIndex(m)
			if sub == nil || sub[2*r.group] < 0 {
				return m
			}
			value := m[sub[2*r.group]:sub[2*r.group+1]]
			if marker.MatchString(value) {
				return m // an earlier rule already dealt with it
			}
			return m[:sub[2*r.group]] + mark + m[sub[2*r.group+1]:]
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

// sensitiveKey matches the name of a JSON field whose value is a secret or
// a personal identifier whatever it looks like.
var sensitiveKey = regexp.MustCompile(`(?i)(passw(or)?d|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|session[_-]?id|cookie|credential|ssn|cvv|card[_-]?number|iban|account[_-]?number)`)

// JSON redacts a JSON document and reports how many redactions it made.
//
// It walks the document instead of matching on its text, because the text
// that matters is usually nested: a model request carries a tool result,
// which is a string holding JSON, which holds the application's response,
// which is again a string holding JSON. Each level is escaped inside the
// one above, and a pattern run over the outer text would not see through
// it. So every string that itself holds a JSON object or array is opened,
// redacted and closed again; every other string is redacted as text; and a
// string under a field with a sensitive name is replaced whole.
//
// Markers left by an earlier redaction are not counted, so the count says
// how much reached this point unredacted. Input that is not JSON is
// redacted as text.
//
// Whether anything was redacted is decided by comparing the document
// before and after, never by counting markers. A secret that itself holds
// marker text would otherwise cancel its own redaction in the count, and
// the document would go out untouched.
func JSON(raw []byte) ([]byte, int) {
	before := strings.Count(string(raw), "[redacted:")
	// count reports the markers added, and at least one when the text changed.
	count := func(out string) int {
		if n := strings.Count(out, "[redacted:") - before; n > 0 {
			return n
		}
		return 1
	}
	asText := func() ([]byte, int) {
		out := Text(string(raw))
		if out == string(raw) {
			return raw, 0
		}
		return []byte(out), count(out)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // numbers pass through exactly as written
	var doc any
	if err := dec.Decode(&doc); err != nil || dec.More() {
		return asText()
	}
	// The same document written out before redaction, to compare with.
	unredacted, err := marshal(doc)
	if err != nil {
		return asText()
	}
	out, err := marshal(walk(doc, 0))
	if err != nil {
		return asText()
	}
	if bytes.Equal(out, unredacted) {
		// Nothing was removed, so the document is returned exactly as it
		// came: a clean request is not rewritten on its way through.
		return raw, 0
	}
	return out, count(string(out))
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// maxDepth bounds how far JSON-inside-a-string is followed.
const maxDepth = 8

// walk redacts a decoded JSON value in place and returns it.
func walk(v any, depth int) any {
	switch t := v.(type) {
	case map[string]any:
		return walkObject(t, depth)
	case []any:
		for i, value := range t {
			t[i] = walk(value, depth)
		}
		return t
	case string:
		return walkString(t, depth)
	}
	return v
}

// walkObject redacts the fields of an object: a string under a sensitive
// name is replaced whole, and every other value is walked.
func walkObject(t map[string]any, depth int) map[string]any {
	for key, value := range t {
		if s, isString := value.(string); isString && sensitiveKey.MatchString(key) && len(s) >= 3 && !marker.MatchString(s) {
			t[key] = "[redacted:secret]"
			continue
		}
		t[key] = walk(value, depth)
	}
	return t
}

// walkString redacts a string: as a nested document when it holds one, and
// as text otherwise.
func walkString(t string, depth int) string {
	trimmed := strings.TrimSpace(t)
	if depth < maxDepth && len(trimmed) > 1 && (trimmed[0] == '{' || trimmed[0] == '[') {
		if out, ok := walkNested(t, trimmed, depth); ok {
			return out
		}
	}
	return Text(t)
}

// walkNested opens a string that holds a JSON document, redacts the
// document and closes it again. It reports false when the string does not
// hold exactly one document.
func walkNested(t, trimmed string, depth int) (string, bool) {
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var inner any
	if dec.Decode(&inner) != nil || dec.More() {
		return "", false
	}
	// Rewritten only if something inside was redacted, so a
	// clean nested document keeps its own spacing.
	unredacted, err := marshal(inner)
	out, err2 := marshal(walk(inner, depth+1))
	if err != nil || err2 != nil {
		return "", false
	}
	if bytes.Equal(out, unredacted) {
		return t, true
	}
	return string(out), true
}
