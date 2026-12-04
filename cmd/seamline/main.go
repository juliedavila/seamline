// Command seamline runs release-time scans.
//
//	seamline version
//	    print the version this binary was built from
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
//	seamline serve -registry FILE -key FILE [-listen ADDR] [-tls-cert FILE -tls-key FILE] [-out DIR] [-state DIR]
//	    run the harness service that pipelines call at release time. A
//	    pipeline authenticates with its CI system's workload token, and may
//	    only request scans of the app the registry binds it to.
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
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/server"
	"github.com/juliedavila/seamline/internal/sink"
	"github.com/juliedavila/seamline/internal/ticket"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "version":
		fmt.Println(orchestrator.HarnessVersion())
	case "keygen":
		keygen(os.Args[2:])
	case "run":
		run(os.Args[2:])
	case "gate":
		regate(os.Args[2:])
	case "serve":
		serve(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: seamline version\n       seamline keygen -out DIR\n       seamline run -registry FILE -key FILE -app NAME -version V -commit SHA -env ENV [-openapi FILE] [-profile NAME] [-out DIR] [-state DIR]\n       seamline gate -registry FILE -run DIR [-state DIR]\n       seamline serve -registry FILE -key FILE [-listen ADDR] [-tls-cert FILE -tls-key FILE] [-out DIR] [-state DIR]")
	os.Exit(1)
}

// parse reads a command's flags. A flag that does not parse is exit code 1,
// "could not start": the flag package's own choice, 2, means a partial scan.
func parse(fs *flag.FlagSet, args []string) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(1)
	}
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "seamline:", err)
	os.Exit(1)
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", ".", "directory to write ticket.key and ticket.pub to")
	parse(fs, args)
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
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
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
	parse(fs, args)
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

// registryForService loads the registry and the runner it names, and
// refuses one the service could do nothing with.
func registryForService(path string) (orchestrator.Registry, orchestrator.Runner, int, error) {
	reg, err := orchestrator.LoadRegistry(path)
	if err != nil {
		return reg, nil, 0, err
	}
	bound := 0
	for _, app := range reg.Apps {
		if app.Pipeline != nil {
			bound++
		}
	}
	if bound == 0 {
		return reg, nil, 0, errors.New("no app in the registry has a pipeline binding, so the service would refuse every request")
	}
	runner, err := orchestrator.NewRunner(reg.Runner)
	return reg, runner, bound, err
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

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	registry := fs.String("registry", "", "the harness registry file")
	keyFile := fs.String("key", os.Getenv("SEAMLINE_TICKET_KEY_FILE"), "the ticket signing key (default $SEAMLINE_TICKET_KEY_FILE)")
	listen := fs.String("listen", "127.0.0.1:8070", "address to listen on")
	cert := fs.String("tls-cert", "", "TLS certificate file; with -tls-key, serve HTTPS")
	tlsKey := fs.String("tls-key", "", "TLS private key file")
	out := fs.String("out", "seamline-runs", "directory for run output")
	state := fs.String("state", "seamline-state", "directory for what the harness remembers between runs")
	maxRuns := fs.Int("max-concurrent", 4, "most scans in progress at once")
	parse(fs, args)
	if *registry == "" || *keyFile == "" {
		usage()
	}
	reg, runner, bound, err := registryForService(*registry)
	if err != nil {
		die(err)
	}
	key, err := ticket.LoadPrivate(*keyFile)
	if err != nil {
		die(fmt.Errorf("ticket signing key: %w", err))
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	// SIGTERM and SIGINT cancel the runs in flight, which stops their
	// plugins, and each run is then recorded as an error before exit.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	orch := &orchestrator.Orchestrator{Registry: reg, Key: key, Runner: runner, OutDir: *out, StateDir: *state}
	// Runs cut off by the last stop are closed as errors before any new one.
	closed, err := orch.RecoverInterrupted(ctx)
	if err != nil {
		die(fmt.Errorf("closing interrupted runs: %w", err))
	}
	for _, id := range closed {
		log.Warn("run", "event", "interrupted", "run", id, "status", orchestrator.StatusError)
	}
	handler := &server.Server{Log: log, MaxConcurrent: *maxRuns, Orch: orch, Base: ctx}
	srv := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	log.Info("startup", "listen", *listen, "apps_with_pipeline", bound, "tls", *cert != "")
	// SIGHUP reads the registry again, so an approval or a suppression does
	// not cost a restart and the scans in flight. A registry that does not
	// load is refused and the one in use stays.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			reg, runner, bound, err := registryForService(*registry)
			if err != nil {
				log.Error("reload", "event", "refused", "problem", err.Error())
				continue
			}
			handler.Reload(reg, runner)
			log.Info("reload", "event", "applied", "apps_with_pipeline", bound)
		}
	}()
	served := make(chan error, 1)
	go func() {
		if *cert != "" || *tlsKey != "" {
			served <- srv.ListenAndServeTLS(*cert, *tlsKey)
		} else {
			// Plain HTTP is for a loopback address or behind a TLS terminator.
			served <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-served:
		die(err)
	case <-ctx.Done():
	}
	log.Info("shutdown", "event", "signal")
	grace, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	_ = srv.Shutdown(grace)
	if !handler.Wait(grace) {
		log.Error("shutdown", "event", "runs still in flight; they will be closed as errors at the next start")
		os.Exit(1)
	}
}

func regate(args []string) {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	registry := fs.String("registry", "", "the harness registry file")
	runDir := fs.String("run", "", "the run directory to judge again")
	state := fs.String("state", "seamline-state", "directory for what the harness remembers between runs")
	parse(fs, args)
	if *registry == "" || *runDir == "" {
		usage()
	}
	reg, err := orchestrator.LoadRegistry(*registry)
	if err != nil {
		die(err)
	}
	rec, err := orchestrator.ReadRecord(filepath.Join(*runDir, "run.json"))
	if err != nil {
		die(err)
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
	// The new decision goes where the run went.
	rec.Gate = d
	deliveries := o.Publish(context.Background(), rec, *runDir, orchestrator.EventGateDecided)
	if why, failed := sink.Failed(deliveries); failed {
		die(fmt.Errorf("the decision could not be recorded: %s", why))
	}
	os.Exit(exitCode(rec.Status, d))
}
