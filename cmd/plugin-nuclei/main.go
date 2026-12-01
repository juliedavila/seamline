// Command plugin-nuclei is the Seamline adapter for the Nuclei template
// scanner. It follows the plugin contract: settings come from the
// environment, and it exits 0 (complete), 2 (partial) or 1 (failed).
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/nuclei"
)

func main() {
	k, err := pluginkit.New(nuclei.Info, pluginkit.ConfigFromEnv())
	if err != nil {
		fmt.Fprintln(os.Stderr, "nuclei:", err)
		os.Exit(pluginkit.ExitFailed)
	}
	templates := os.Getenv("SEAMLINE_NUCLEI_TEMPLATES")
	if templates == "" {
		templates = "/opt/seamline/templates"
	}
	ctx, cancel := context.WithTimeout(context.Background(), nuclei.Timeout(k))
	defer cancel()

	summary, runErr := nuclei.Run(ctx, k, nuclei.Options{
		Binary:    os.Getenv("SEAMLINE_NUCLEI_BIN"),
		Templates: templates,
		Persona:   os.Getenv("SEAMLINE_PERSONA"),
		Debug:     os.Getenv("SEAMLINE_DEBUG") != "",
	})
	if err := k.Finish(summary); err != nil {
		fmt.Fprintln(os.Stderr, "nuclei:", err)
		os.Exit(pluginkit.ExitFailed)
	}
	switch {
	case runErr != nil:
		fmt.Fprintln(os.Stderr, "nuclei:", runErr)
		os.Exit(pluginkit.ExitFailed)
	case summary.Partial:
		os.Exit(pluginkit.ExitPartial)
	}
}
