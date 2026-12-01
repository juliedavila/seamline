// Command plugin-persona-swap is the Seamline persona-swap plugin. It reads
// its job and proxy settings from the plugin contract's environment
// variables and exits 0 (complete), 2 (partial) or 1 (failed).
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/personaswap"
)

func main() {
	k, err := pluginkit.New(personaswap.Info, pluginkit.ConfigFromEnv())
	if err != nil {
		fmt.Fprintln(os.Stderr, "persona-swap:", err)
		os.Exit(pluginkit.ExitFailed)
	}
	minutes := k.Job.Budget.MaxMinutes
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(minutes)*time.Minute)
	defer cancel()

	summary, runErr := personaswap.Run(ctx, k)
	if err := k.Finish(summary); err != nil {
		fmt.Fprintln(os.Stderr, "persona-swap:", err)
		os.Exit(pluginkit.ExitFailed)
	}
	switch {
	case runErr != nil:
		fmt.Fprintln(os.Stderr, "persona-swap:", runErr)
		os.Exit(pluginkit.ExitFailed)
	case summary.Partial:
		os.Exit(pluginkit.ExitPartial)
	}
}
