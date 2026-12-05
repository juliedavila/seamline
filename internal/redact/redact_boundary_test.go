package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

// Claim: only the secret part of a match is replaced. The text on both
// sides of it stays, so a reader can still tell what the value was for.
func TestOnlyTheSecretPartOfAMatchIsReplaced(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"password in a URL": {
			"postgres://orders:Sup3rS3cret@db.example.test/orders",
			"postgres://orders:[redacted:url-password]@db.example.test/orders",
		},
		"bearer credential": {
			"sent as Bearer abcDEF123456ghiJKL, next",
			"sent as Bearer [redacted:credential], next",
		},
		"password in JSON": {
			`{"password":"hunter2-correct","role":"admin"}`,
			`{"password":"[redacted:secret]","role":"admin"}`,
		},
	} {
		if out := Text(c.in); out != c.want {
			t.Errorf("%s: got %q, want %q", name, out, c.want)
		}
	}
}

// Claim: a URL whose password is already a marker is left as it is. The
// character after the password is not part of it, so it does not make the
// marker look like a new secret.
func TestAURLPasswordThatIsAlreadyAMarkerIsLeftAlone(t *testing.T) {
	in := "postgres://orders:[redacted:secret]@db.example.test/orders"
	if out := Text(in); out != in {
		t.Errorf("redacted again: %q", out)
	}
	if out := Text(Text("postgres://orders:Sup3rS3cret@db.example.test/orders")); out != "postgres://orders:[redacted:url-password]@db.example.test/orders" {
		t.Errorf("a second pass changed the text: %q", out)
	}
}

// Claim: the cap is a number of bytes that may be kept. Text of exactly
// that length is whole, one byte more is cut, and a cap of zero or less
// means no cap.
func TestCappedCutsOnlyTextLongerThanTheCap(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"12345", 5, "12345"},
		{"123456", 5, "12345\n[truncated 1 bytes]"},
		{"12345", 0, "12345"},
		{"12345", -1, "12345"},
		{"", 0, ""},
	} {
		if out := Capped(c.in, c.max); out != c.want {
			t.Errorf("Capped(%q, %d) = %q, want %q", c.in, c.max, out, c.want)
		}
	}
}

// Claim: text that is not valid UTF-8 is still cut without a crash.
// Evidence can hold raw bytes, and a run of continuation bytes at the
// start has no character boundary to step back to.
func TestCappedHandlesTextThatStartsWithContinuationBytes(t *testing.T) {
	in := "\x80\x80\x80abc"
	if out, want := Capped(in, 2), "\n[truncated 6 bytes]"; out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

// Claim: a card number is found by the Luhn check over all of its digits,
// zeros and nines included, at every length a card can have (13 to 19).
func TestCardNumbersAreCheckedOverEveryDigit(t *testing.T) {
	for name, card := range map[string]string{
		"sixteen digits with a zero":   "4012888888881881",
		"sixteen digits with nines":    "5019717010103742",
		"thirteen digits":              "4222222222222",
		"nineteen digits":              "6799990100000000019",
		"nineteen digits, in groups":   "6799 9901 0000 0000 019",
		"thirteen digits, with dashes": "4222-2222-2222-2",
	} {
		in := "card " + card + " on file"
		if out, want := Text(in), "card [redacted:card] on file"; out != want {
			t.Errorf("%s: got %q, want %q", name, out, want)
		}
	}
	// The same lengths with a wrong check digit are ordinary numbers.
	for _, number := range []string{"4012888888881882", "4222222222223", "6799990100000000018"} {
		in := "order " + number + " shipped"
		if out := Text(in); out != in {
			t.Errorf("changed %q to %q", in, out)
		}
	}
}

// Claim: the count is of redactions made in this pass. Markers that were
// already in the document are not added to it.
func TestJSONDoesNotCountMarkersThatWereAlreadyThere(t *testing.T) {
	out, n := JSON([]byte(`{"owner":"[redacted:email]","note":"see [redacted:email]","password":"hunter2-correct"}`))
	if n != 1 {
		t.Errorf("counted %d redactions, want 1: %s", n, out)
	}
	if want := `{"note":"see [redacted:email]","owner":"[redacted:email]","password":"[redacted:secret]"}`; string(out) != want {
		t.Errorf("got %s, want %s", out, want)
	}
	// The same holds for input that is not JSON.
	out, n = JSON([]byte("from [redacted:email] to bob@example.test"))
	if n != 1 || string(out) != "from [redacted:email] to [redacted:email]" {
		t.Errorf("plain text: %d redaction(s), output %s", n, out)
	}
}

// Claim: a value of three characters under a sensitive name is redacted,
// which covers a card's security code. Two characters are left, as they
// are in text.
func TestAThreeCharacterValueUnderASensitiveNameIsRedacted(t *testing.T) {
	out, n := JSON([]byte(`{"cvv":"123"}`))
	if string(out) != `{"cvv":"[redacted:secret]"}` || n != 1 {
		t.Errorf("three characters: %d redaction(s), output %s", n, out)
	}
	short := `{"cvv":"12"}`
	if out, n := JSON([]byte(short)); string(out) != short || n != 0 {
		t.Errorf("two characters: %d redaction(s), output %s", n, out)
	}
}

// Claim: a string that holds a JSON array is opened like one that holds an
// object. A secret with spaces in it is then replaced whole; read as text,
// only its first word would be.
func TestAnArrayHeldInAStringIsOpened(t *testing.T) {
	out, n := JSON([]byte(`{"result":"[{\"password\":\"correct horse battery\"}]"}`))
	if want := `{"result":"[{\"password\":\"[redacted:secret]\"}]"}`; string(out) != want || n != 1 {
		t.Errorf("%d redaction(s), got %s, want %s", n, out, want)
	}
}

// nested wraps inner in levels JSON arrays, each holding the last as a string.
func nested(t *testing.T, inner string, levels int) []byte {
	t.Helper()
	for i := 0; i < levels; i++ {
		b, err := json.Marshal([]string{inner})
		if err != nil {
			t.Fatal(err)
		}
		inner = string(b)
	}
	return []byte(inner)
}

// innermost undoes nested and returns the string at the centre.
func innermost(t *testing.T, doc []byte, levels int) string {
	t.Helper()
	s := string(doc)
	for i := 0; i < levels; i++ {
		var level []string
		if err := json.Unmarshal([]byte(s), &level); err != nil || len(level) != 1 {
			t.Fatalf("level %d is not an array of one string: %v in %s", i, err, s)
		}
		s = level[0]
	}
	return s
}

// Claim: documents inside strings are opened down to maxDepth levels and
// no further. A document at the limit is opened and written out again
// compactly; one level deeper is redacted as text and keeps its spacing.
// Either way the secret is gone.
func TestNestingIsFollowedExactlyToTheLimit(t *testing.T) {
	secret := `{ "password": "hunter2-correct" }`

	out, n := JSON(nested(t, secret, maxDepth))
	if got, want := innermost(t, out, maxDepth), `{"password":"[redacted:secret]"}`; got != want || n != 1 {
		t.Errorf("at the limit: %d redaction(s), got %s, want %s", n, got, want)
	}

	out, n = JSON(nested(t, secret, maxDepth+1))
	if got, want := innermost(t, out, maxDepth+1), `{ "password": "[redacted:secret]" }`; got != want || n != 1 {
		t.Errorf("past the limit: %d redaction(s), got %s, want %s", n, got, want)
	}
	if strings.Contains(string(out), "hunter2") {
		t.Errorf("past the limit the secret survived: %s", out)
	}
}

func TestAQuotedSecretWithSpacesIsRedactedWhole(t *testing.T) {
	cases := map[string]string{
		`{"password":"correct horse battery"}`:    `{"password":"[redacted:secret]"}`,
		`password="correct horse battery" user=a`: `password="[redacted:secret]" user=a`,
		`api_key: 'one two three', next`:          `api_key: '[redacted:secret]', next`,
		`{"token":"a \"quoted\" part"}`:           `{"token":"[redacted:secret]"}`,
		// A value with no quotes still ends at the first space.
		`password: hunter2 and more`: `password: [redacted:secret] and more`,
		// A quote does not run past the end of its line.
		"secret=\"abc\ndef\"": "secret=\"[redacted:secret]\ndef\"",
	}
	for in, want := range cases {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

// Claim: after a scheme word such as Bearer, the token is what is replaced,
// however short, and the scheme word stays.
func TestAShortTokenAfterASchemeWordIsRedacted(t *testing.T) {
	for in, want := range map[string]string{
		"Authorization: Bearer abc123":    "Authorization: Bearer [redacted:secret]",
		"authorization=Basic dXNlcjpw":    "authorization=Basic [redacted:secret]",
		"Proxy-Authorization: Bearer xyz": "Proxy-Authorization: Bearer [redacted:secret]",
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}
