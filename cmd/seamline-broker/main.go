// Command seamline-broker runs the Seamline identity broker.
//
//	seamline-broker -config broker.json                 serve the scope proxy
//	seamline-broker -config broker.json -negative-test  check that test
//	    sessions are refused where they must be, then exit
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/juliedavila/seamline/internal/broker"
)

func main() {
	configPath := flag.String("config", "broker.json", "path to the broker configuration file")
	negative := flag.Bool("negative-test", false, "run the negative tests and exit")
	wait := flag.Duration("wait", 0, "with -negative-test: keep retrying for this long while the identity provider starts")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := broker.LoadConfig(*configPath)
	if err != nil {
		log.Error("startup", "err", err.Error())
		os.Exit(1)
	}
	b, err := broker.New(cfg, log, broker.Options{})
	if err != nil {
		log.Error("startup", "err", err.Error())
		os.Exit(1)
	}

	if *negative {
		runNegativeTests(b, log, *wait)
		return
	}

	listen := cfg.Listen
	if listen == "" {
		listen = ":8090"
	}
	tlsConfig, err := cfg.Callers().TLSConfig()
	if err != nil {
		log.Error("startup", "err", err.Error())
		os.Exit(1)
	}
	srv := &http.Server{Addr: listen, Handler: b, ReadHeaderTimeout: 10 * time.Second, TLSConfig: tlsConfig}
	log.Info("startup", "listen", listen, "tls", tlsConfig != nil, "apps", len(cfg.Apps), "allowed_issuers", cfg.AllowedIssuers)
	serve := srv.ListenAndServe
	if tlsConfig != nil {
		// The certificate is already in the TLS setup.
		serve = func() error { return srv.ListenAndServeTLS("", "") }
	}
	if err := serve(); err != nil {
		log.Error("shutdown", "err", err.Error())
		os.Exit(1)
	}
}

// runNegativeTests runs the negative tests, retrying for up to wait, and
// prints the result. It exits the process with status 1 if they did not pass.
func runNegativeTests(b *broker.Broker, log *slog.Logger, wait time.Duration) {
	deadline := time.Now().Add(wait)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		results, err := b.RunNegativeTests(ctx)
		cancel()
		// A test that could not be made is retried while waiting; a test
		// session that was ACCEPTED is final and never retried.
		if err == nil || anyAccepted(results) || time.Now().After(deadline) {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"negative_tests": results, "passed": err == nil})
			if err != nil {
				log.Error("negative-test", "err", err.Error())
				os.Exit(1)
			}
			return
		}
		time.Sleep(3 * time.Second)
	}
}

// anyAccepted reports whether any endpoint accepted a test session.
func anyAccepted(results []broker.NegativeResult) bool {
	accepted := false
	for _, r := range results {
		if r.Error == "" && !r.Refused {
			accepted = true
		}
	}
	return accepted
}
