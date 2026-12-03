// Command plugin-agent is the Seamline agent plugin: an AI model probing
// the app under test through two tools. It follows the plugin contract.
//
// The model is configured by the harness, in the environment:
//
//	SEAMLINE_MODEL_API         "anthropic" or "openai" (the chat-completions shape)
//	SEAMLINE_MODEL_URL         base URL of the model API, reached through the scope proxy
//	SEAMLINE_MODEL             model name
//	SEAMLINE_AGENT_MAX_STEPS   optional: tool calls allowed (default 40)
//	SEAMLINE_AGENT_MAX_TOKENS  optional: tokens allowed across the run (default 200000)
//
// There is no API key here. The scope proxy attaches it.
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/agent"
)

func main() {
	k, err := pluginkit.New(agent.Info, pluginkit.ConfigFromEnv())
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(pluginkit.ExitFailed)
	}
	api, base, model := os.Getenv("SEAMLINE_MODEL_API"), os.Getenv("SEAMLINE_MODEL_URL"), os.Getenv("SEAMLINE_MODEL")
	if (api != agent.APIAnthropic && api != agent.APIOpenAI) || base == "" || model == "" {
		fmt.Fprintln(os.Stderr, "agent: SEAMLINE_MODEL_API (anthropic or openai), SEAMLINE_MODEL_URL and SEAMLINE_MODEL are required")
		os.Exit(pluginkit.ExitFailed)
	}
	limits := agent.Limits{}
	// Unset means the default. A value that is not a positive number is a
	// mistake, and is not quietly read as the default.
	for name, into := range map[string]*int{"SEAMLINE_AGENT_MAX_STEPS": &limits.MaxSteps, "SEAMLINE_AGENT_MAX_TOKENS": &limits.MaxTokens} {
		v := os.Getenv(name)
		if v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			fmt.Fprintf(os.Stderr, "agent: %s must be a positive whole number, not %q\n", name, v)
			os.Exit(pluginkit.ExitFailed)
		}
		*into = n
	}

	client := &agent.Client{API: api, BaseURL: base, Model: model, MaxTokens: 2048,
		Send: func(ctx context.Context, url string, headers map[string]string, body []byte) (int, []byte, error) {
			resp, err := k.Service(ctx, "POST", url, headers, body)
			if err != nil {
				return 0, nil, err
			}
			if resp.BlockReason != "" {
				return 0, nil, fmt.Errorf("the scope proxy refused the model call: %s", resp.BlockReason)
			}
			return resp.Status, resp.Body, nil
		}}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(k.Job.Budget.MaxMinutes)*time.Minute)
	defer cancel()
	summary, runErr := agent.Run(ctx, k, client.Next, api, model, limits)
	if err := k.Finish(summary); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(pluginkit.ExitFailed)
	}
	switch {
	case runErr != nil:
		fmt.Fprintln(os.Stderr, "agent:", runErr)
		os.Exit(pluginkit.ExitFailed)
	case summary.Partial:
		os.Exit(pluginkit.ExitPartial)
	}
}
