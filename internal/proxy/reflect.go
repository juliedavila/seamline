package proxy

import (
	"net/http"
	"net/url"
	"strings"
)

// minSecret is the shortest credential worth searching for. Shorter than
// this and ordinary header values would match by accident.
const minSecret = 8

// dropHeadersCarrying removes every response header that holds a credential
// the proxy attached to the request. An app that echoes a request header,
// for example into a debug or trace header, would otherwise hand the
// plugin the session it is never meant to see. It returns the names removed.
//
// Each secret is looked for as it was sent and URL-escaped. The response
// body is not searched: see the threat model.
func dropHeadersCarrying(h http.Header, secrets ...string) []string {
	var needles []string
	for _, s := range secrets {
		if len(s) < minSecret {
			continue
		}
		needles = append(needles, s)
		if e := url.QueryEscape(s); e != s {
			needles = append(needles, e)
		}
	}
	var removed []string
	for name, values := range h {
		for _, v := range values {
			if containsAny(v, needles) {
				h.Del(name)
				removed = append(removed, name)
				break
			}
		}
	}
	return removed
}

func containsAny(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}
