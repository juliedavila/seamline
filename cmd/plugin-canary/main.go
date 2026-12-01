// Command plugin-canary is the harness's sign-in check. It follows the
// plugin contract, reads the path to call from SEAMLINE_CANARY_PATH, and
// exits 0 only if every persona in the job got an authenticated answer.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/canary"
)

func main() {
	k, err := pluginkit.New(canary.Info, pluginkit.ConfigFromEnv())
	if err != nil {
		fmt.Fprintln(os.Stderr, "canary:", err)
		os.Exit(pluginkit.ExitFailed)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(k.Job.Budget.MaxMinutes)*time.Minute)
	defer cancel()
	summary, runErr := canary.Run(ctx, k, os.Getenv("SEAMLINE_CANARY_PATH"))
	if err := k.Finish(summary); err != nil {
		fmt.Fprintln(os.Stderr, "canary:", err)
		os.Exit(pluginkit.ExitFailed)
	}
	if runErr != nil {
		fmt.Fprintln(os.Stderr, "canary:", runErr)
		os.Exit(pluginkit.ExitFailed)
	}
}
