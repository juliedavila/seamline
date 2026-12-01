// Command seamline runs release-time scans.
//
//	seamline keygen -out DIR
//	    create a ticket signing key pair (ticket.key, ticket.pub)
//
//	seamline run -registry FILE -key FILE -app NAME -version V -commit SHA -env ENV [-openapi FILE] [-profile NAME] [-out DIR]
//	    scan one release and print the run record
//
// run exits 0 when the scan completed, 2 when it was partial and 1 when it
// failed or could not start. Findings do not change the exit code: this
// command reports whether the scan can be trusted, not whether to release.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/ticket"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "run":
		run(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: seamline keygen -out DIR\n       seamline run -registry FILE -key FILE -app NAME -version V -commit SHA -env ENV [-openapi FILE] [-profile NAME] [-out DIR]")
	os.Exit(1)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "seamline:", err)
	os.Exit(1)
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", ".", "directory to write ticket.key and ticket.pub to")
	_ = fs.Parse(args)
	pub, priv, err := ticket.GenerateKey()
	if err != nil {
		die(err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		die(err)
	}
	// O_EXCL: never overwrite a key that proxies may already trust.
	write := func(name, content string, mode os.FileMode) {
		f, err := os.OpenFile(filepath.Join(*out, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			die(err)
		}
		if _, err := f.WriteString(content); err != nil {
			die(err)
		}
		if err := f.Close(); err != nil {
			die(err)
		}
	}
	write("ticket.key", ticket.EncodePrivate(priv), 0o600)
	write("ticket.pub", ticket.EncodePublic(pub), 0o644)
	fmt.Fprintf(os.Stderr, "wrote %s (keep secret: it signs job tickets) and %s (give to the scope proxy)\n",
		filepath.Join(*out, "ticket.key"), filepath.Join(*out, "ticket.pub"))
}

func run(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	registry := fs.String("registry", "", "the harness registry file")
	keyFile := fs.String("key", os.Getenv("SEAMLINE_TICKET_KEY_FILE"), "the ticket signing key (default $SEAMLINE_TICKET_KEY_FILE)")
	out := fs.String("out", "seamline-runs", "directory for run output")
	var rel orchestrator.Release
	fs.StringVar(&rel.App, "app", "", "application name, as the registry knows it")
	fs.StringVar(&rel.Version, "version", "", "released version")
	fs.StringVar(&rel.Commit, "commit", "", "released commit")
	fs.StringVar(&rel.Env, "env", "", "pre-production environment the release went to")
	fs.StringVar(&rel.Profile, "profile", "", "scan profile (default release-fast)")
	fs.StringVar(&rel.OpenAPIFile, "openapi", "", "the app's OpenAPI document, from the repository at the released commit")
	_ = fs.Parse(args)
	if *registry == "" || *keyFile == "" || rel.App == "" || rel.Env == "" {
		usage()
	}

	reg, err := orchestrator.LoadRegistry(*registry)
	if err != nil {
		die(err)
	}
	key, err := ticket.LoadPrivate(*keyFile)
	if err != nil {
		die(fmt.Errorf("ticket signing key: %w", err))
	}
	runner, err := orchestrator.NewRunner(reg.Runner)
	if err != nil {
		die(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	o := &orchestrator.Orchestrator{Registry: reg, Key: key, Runner: runner, OutDir: *out}
	rec, err := o.Run(ctx, rel)
	if err != nil {
		die(err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rec)
	switch rec.Status {
	case orchestrator.StatusComplete:
	case orchestrator.StatusPartial:
		os.Exit(2)
	default:
		os.Exit(1)
	}
}
