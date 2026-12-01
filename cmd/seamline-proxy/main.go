// Command seamline-proxy runs the Seamline scope proxy.
package main

import (
	"crypto/x509"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/juliedavila/seamline/internal/proxy"
)

func main() {
	configPath := flag.String("config", "proxy.json", "path to the proxy configuration file")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	fatal := func(err error) {
		log.Error("startup", "err", err.Error())
		os.Exit(1)
	}

	cfg, err := proxy.LoadConfig(*configPath)
	if err != nil {
		fatal(err)
	}
	var opts proxy.Options
	if cfg.UpstreamCAFile != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pem, err := os.ReadFile(cfg.UpstreamCAFile)
		if err != nil {
			fatal(err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			log.Error("startup", "err", "no certificates found in "+cfg.UpstreamCAFile)
			os.Exit(1)
		}
		opts.UpstreamRoots = pool
	}
	p, err := proxy.NewWithOptions(cfg, log, opts)
	if err != nil {
		fatal(err)
	}
	listen := cfg.Listen
	if listen == "" {
		listen = ":8080"
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Info("startup", "listen", listen, "jobs", len(cfg.Jobs), "tls_interception", p.CACertPEM() != nil)
	if err := srv.ListenAndServe(); err != nil {
		log.Error("shutdown", "err", err.Error())
		os.Exit(1)
	}
}
