package proxy

import (
	"net"
	"testing"
	"time"
)

// Claim: a connection opened while a ticket was valid stops working when
// the ticket expires.
func TestAConnectionEndsWhenTheTicketExpires(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	endAtExpiry(near, &job{expires: time.Now().Add(100 * time.Millisecond)})
	start := time.Now()
	if _, err := near.Read(make([]byte, 1)); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("read after expiry: %v after %s", err, time.Since(start))
	}
	if _, err := near.Write([]byte("x")); err == nil {
		t.Fatal("a write went through after the ticket expired")
	}
	// A job from static configuration has no expiry and no deadline.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	endAtExpiry(a, &job{})
	go func() { _, _ = b.Write([]byte("x")) }()
	if _, err := a.Read(make([]byte, 1)); err != nil {
		t.Fatalf("no expiry: %v", err)
	}
}
