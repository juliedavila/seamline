// Command demo-api runs the deliberately vulnerable demo orders API.
// It exists to prove the harness. Never deploy it anywhere real.
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/juliedavila/seamline/internal/demoapi"
)

func main() {
	listen := flag.String("listen", ":9000", "address to listen on")
	issuer := flag.String("issuer", "", "accept only access tokens from this OIDC issuer (default: static demo tokens)")
	clientID := flag.String("client-id", "", "with -issuer: the client the tokens must be issued to")
	tlsListen := flag.String("tls-listen", "", "also serve HTTPS on this address, with -tls-cert and -tls-key")
	tlsCert := flag.String("tls-cert", "", "certificate file for -tls-listen")
	tlsKey := flag.String("tls-key", "", "private key file for -tls-listen")
	fixed := flag.Bool("fixed", os.Getenv("SEAMLINE_DEMO_FIXED") == "1", "close the four seeded flaws, to show a scan that passes (default: SEAMLINE_DEMO_FIXED=1)")
	flag.Parse()
	api := demoapi.New()
	if *issuer != "" {
		api = demoapi.NewWithIssuer(*issuer, *clientID)
		log.Printf("accepting tokens from %s only", *issuer)
	}
	if *fixed {
		api.Fixed()
		log.Printf("the four seeded flaws are closed (-fixed)")
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if *tlsListen != "" {
		// The same app over HTTPS, so a scan through TLS interception can
		// be checked against the plain one.
		secure := &http.Server{Addr: *tlsListen, Handler: api.Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() { log.Fatal(secure.ListenAndServeTLS(*tlsCert, *tlsKey)) }()
		log.Printf("demo-api also listening for HTTPS on %s", *tlsListen)
	}
	if *fixed {
		log.Printf("demo-api (flaws closed) listening on %s", *listen)
	} else {
		log.Printf("demo-api (deliberately vulnerable) listening on %s", *listen)
	}
	log.Fatal(srv.ListenAndServe())
}
