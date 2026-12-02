// Command seamline runs release-time scans.
//
//	seamline keygen -out DIR
//	    create a ticket signing key pair (ticket.key, ticket.pub)
//
//	seamline run -registry FILE -key FILE -app NAME -version V -commit SHA -env ENV [-openapi FILE] [-profile NAME] [-out DIR] [-state DIR]
//	    scan one release, apply the app's gate policy, and print the run record
//
//	seamline gate -registry FILE -run DIR [-state DIR]
//	    apply the gate policy again to a finished run, for example after
//	    security approved widened access or a suppression was added
//
// Exit codes, when the app's gate is in enforce mode:
//
//	0  pass
//	1  error: the scan cannot be trusted, or it could not start
//	3  fail: a blocking finding or a broken floor rule
//	4  review: the release widens declared access and security has not approved it
//
// Without a gate policy, or with the gate in warn mode, the exit code says
// only whether the scan can be trusted: 0 complete, 2 partial, 1 error.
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

	"github.com/juliedavila/seamline/internal/gate"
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
	case "gate":
		regate(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: seamline keygen -out DIR\n       seamline run -registry FILE -key FILE -app NAME -version V -commit SHA -env ENV [-openapi FILE] [-profile NAME] [-out DIR] [-state DIR]\n       seamline gate -registry FILE -run DIR [-state DIR]")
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
	state := fs.String("state", "seamline-state", "directory for what the harness remembers between runs")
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

	o := &orchestrator.Orchestrator{Registry: reg, Key: key, Runner: runner, OutDir: *out, StateDir: *state}
	rec, err := o.Run(ctx, rel)
	if err != nil {
		die(err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rec)
	os.Exit(exitCode(rec.Status, rec.Gate))
}

// exitCode turns a run's status and gate decision into the process exit code.
func exitCode(status string, d *gate.Decision) int {
	if d != nil && d.Mode == gate.Enforce {
		switch d.Decision {
		case gate.Pass:
			return 0
		case gate.Fail:
			return 3
		case gate.Review:
			return 4
		}
		return 1
	}
	switch status {
	case orchestrator.StatusComplete:
		return 0
	case orchestrator.StatusPartial:
		return 2
	}
	return 1
}

func regate(args []string) {
	fs := flag.NewFlagSet("gate", flag.ExitOnError)
	registry := fs.String("registry", "", "the harness registry file")
	runDir := fs.String("run", "", "the run directory to judge again")
	state := fs.String("state", "seamline-state", "directory for what the harness remembers between runs")
	_ = fs.Parse(args)
	if *registry == "" || *runDir == "" {
		usage()
	}
	reg, err := orchestrator.LoadRegistry(*registry)
	if err != nil {
		die(err)
	}
	raw, err := os.ReadFile(filepath.Join(*runDir, "run.json"))
	if err != nil {
		die(err)
	}
	var rec orchestrator.Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		die(fmt.Errorf("run.json: %w", err))
	}
	app, ok := reg.Apps[rec.Release.App]
	if !ok || app.Gate == nil {
		die(fmt.Errorf("app %q has no gate policy in the registry", rec.Release.App))
	}
	o := &orchestrator.Orchestrator{Registry: reg, StateDir: *state}
	d, err := o.Gate(rec, *runDir, app)
	if err != nil {
		die(err)
	}
	out, _ := json.MarshalIndent(d, "", "  ")
	if err := os.WriteFile(filepath.Join(*runDir, "gate.json"), append(out, '\n'), 0o644); err != nil {
		die(err)
	}
	fmt.Println(string(out))
	os.Exit(exitCode(rec.Status, d))
}
