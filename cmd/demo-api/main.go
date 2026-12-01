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
	flag.Parse()
	srv := &http.Server{
		Addr:              *listen,
		Handler:           demoapi.New().Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("demo-api (deliberately vulnerable) listening on %s", *listen)
	log.Fatal(srv.ListenAndServe())
}
