// Command scripted-model is a stand-in for a model API, for the local
// reference stack and CI. It plays a fixed script against the demo orders
// API in either API shape. It is a test double: it does no reasoning.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/juliedavila/seamline/internal/modeltest"
)

func main() {
	listen := flag.String("listen", ":9100", "address to listen on")
	key := flag.String("require-key", "", "refuse requests whose x-api-key or bearer token is not this value")
	flag.Parse()
	script := &modeltest.Server{Steps: modeltest.DemoScript()}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *key != "" && r.Header.Get("x-api-key") != *key && r.Header.Get("Authorization") != "Bearer "+*key {
			http.Error(w, `{"error":"invalid api key"}`, http.StatusUnauthorized)
			return
		}
		script.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("scripted model listening on %s", *listen)
	log.Fatal(srv.ListenAndServe())
}
