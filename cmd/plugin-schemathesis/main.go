// Command plugin-schemathesis is the Seamline adapter for the Schemathesis
// API fuzzer. It follows the plugin contract: settings come from the
// environment, and it exits 0 (complete), 2 (partial) or 1 (failed).
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/schemathesis"
)

func main() {
	k, err := pluginkit.New(schemathesis.Info, pluginkit.ConfigFromEnv())
	if err != nil {
		fmt.Fprintln(os.Stderr, "schemathesis:", err)
		os.Exit(pluginkit.ExitFailed)
	}
	ctx, cancel := context.WithTimeout(context.Background(), schemathesis.Timeout(k))
	defer cancel()

	summary, runErr := schemathesis.Run(ctx, k, schemathesis.Options{
		Binary:  os.Getenv("SEAMLINE_SCHEMATHESIS_BIN"),
		Persona: os.Getenv("SEAMLINE_PERSONA"),
	})
	if err := k.Finish(summary); err != nil {
		fmt.Fprintln(os.Stderr, "schemathesis:", err)
		os.Exit(pluginkit.ExitFailed)
	}
	switch {
	case runErr != nil:
		fmt.Fprintln(os.Stderr, "schemathesis:", runErr)
		os.Exit(pluginkit.ExitFailed)
	case summary.Partial:
		os.Exit(pluginkit.ExitPartial)
	}
}
