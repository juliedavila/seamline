// Command demo-api runs the deliberately vulnerable demo orders API.
// It exists to prove the harness. Never deploy it anywhere real.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/juliedavila/seamline/internal/demoapi"
)

func main() {
	listen := flag.String("listen", ":9000", "address to listen on")
	issuer := flag.String("issuer", "", "accept only access tokens from this OIDC issuer (default: static demo tokens)")
	clientID := flag.String("client-id", "", "with -issuer: the client the tokens must be issued to")
	flag.Parse()
	api := demoapi.New()
	if *issuer != "" {
		api = demoapi.NewWithIssuer(*issuer, *clientID)
		log.Printf("accepting tokens from %s only", *issuer)
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("demo-api (deliberately vulnerable) listening on %s", *listen)
	log.Fatal(srv.ListenAndServe())
}
