package proxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// resolveEverythingTo returns a resolver that answers every name with one
// address. It speaks DNS to an in-memory stub, so no query leaves the test.
func resolveEverythingTo(addr netip.Addr) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go answerDNS(server, addr)
		return client, nil
	}}
}

// answerDNS serves length-prefixed DNS queries on conn until it closes. A
// query for the address's own record type gets the address; any other query
// gets an empty answer.
func answerDNS(conn net.Conn, addr netip.Addr) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	const typeA, typeAAAA = 1, 28
	for {
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, query); err != nil || len(query) < 17 {
			return
		}
		end := 12 // the question follows the 12-byte header
		for end < len(query) && query[end] != 0 {
			end += int(query[end]) + 1
		}
		end += 5 // the name's closing zero, then type and class
		if end > len(query) {
			return
		}
		qtype := binary.BigEndian.Uint16(query[end-4:])
		ip := addr.AsSlice()
		answer := (qtype == typeA && addr.Is4()) || (qtype == typeAAAA && addr.Is6())

		reply := []byte{query[0], query[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}
		reply = append(reply, query[12:end]...)
		if answer {
			reply[7] = 1
			reply = append(reply, 0xc0, 0x0c) // the name, as a pointer to the question
			reply = binary.BigEndian.AppendUint16(reply, qtype)
			reply = append(reply, 0, 1, 0, 0, 0, 60) // class IN, sixty-second TTL
			reply = binary.BigEndian.AppendUint16(reply, uint16(len(ip)))
			reply = append(reply, ip...)
		}
		out := binary.BigEndian.AppendUint16(nil, uint16(len(reply)))
		if _, err := conn.Write(append(out, reply...)); err != nil {
			return
		}
	}
}

// startProxyResolving runs a proxy for one job whose name lookups all
// answer addr.
func startProxyResolving(t *testing.T, addr string, pol Policy) string {
	t.Helper()
	p, err := New(Config{Jobs: []Policy{pol}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.resolver = resolveEverythingTo(netip.MustParseAddr(addr))
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv.URL
}

// Claim: a target given by name is looked up and reached at the address the
// name resolves to.
func TestATargetNamedByHostnameIsReached(t *testing.T) {
	up := echoServer(t)
	_, port, _ := net.SplitHostPort(hostOf(t, up.URL))
	px := startProxyResolving(t, "127.0.0.1", Policy{JobID: "j1", MaxRequests: 10, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{"app.example.test:" + port}, AllowLoopback: true})
	resp, body := do(t, clientFor(t, px, "j1", "t1"), "GET", "http://app.example.test:"+port+"/orders", nil)
	if resp.StatusCode != http.StatusOK || body != "GET /orders" {
		t.Fatalf("got %d %q (%s), want the request forwarded", resp.StatusCode, body, resp.Header.Get("X-Seamline-Block-Reason"))
	}
}

// Claim: an allowed name that resolves to an address the proxy never
// connects to is refused, so a DNS answer cannot point a job at a metadata
// service or at the proxy's own machine.
func TestAnAllowedNameThatResolvesToABlockedAddressIsRefused(t *testing.T) {
	up := echoServer(t)
	_, port, _ := net.SplitHostPort(hostOf(t, up.URL))
	for name, c := range map[string]struct {
		addr     string
		loopback bool
	}{
		"metadata service":              {"169.254.169.254", true},
		"IPv6 metadata service":         {"fd00:ec2::254", true},
		"IPv6 link-local":               {"fe80::1", true},
		"unspecified address":           {"0.0.0.0", true},
		"loopback when it is not opted": {"127.0.0.1", false},
	} {
		px := startProxyResolving(t, c.addr, Policy{JobID: "j1", MaxRequests: 10, TokenSHA256: hashToken("t1"),
			AllowedHosts: []string{"app.example.test:" + port}, AllowLoopback: c.loopback})
		resp, body := do(t, clientFor(t, px, "j1", "t1"), "GET", "http://app.example.test:"+port+"/orders", nil)
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Seamline-Block-Reason") != ReasonAddressBlocked {
			t.Errorf("%s: status %d reason %q body %q, want 403 %s", name, resp.StatusCode,
				resp.Header.Get("X-Seamline-Block-Reason"), strings.TrimSpace(body), ReasonAddressBlocked)
		}
	}
}
