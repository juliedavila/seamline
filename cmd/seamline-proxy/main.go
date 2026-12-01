// Command seamline-proxy runs the Seamline scope proxy.
package main

import (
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
	cfg, err := proxy.LoadConfig(*configPath)
	if err != nil {
		log.Error("startup", "err", err.Error())
		os.Exit(1)
	}
	p, err := proxy.New(cfg, log)
	if err != nil {
		log.Error("startup", "err", err.Error())
		os.Exit(1)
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
	log.Info("startup", "listen", listen, "jobs", len(cfg.Jobs))
	if err := srv.ListenAndServe(); err != nil {
		log.Error("shutdown", "err", err.Error())
		os.Exit(1)
	}
}
