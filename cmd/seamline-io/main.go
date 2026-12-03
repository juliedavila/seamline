// Command seamline-io is the helper that runs beside a plugin in a task
// with no shared disk, such as an AWS Fargate task.
//
//	seamline-io fetch          download the job file (and OpenAPI document) before the plugin starts,
//	                           and install this program on the shared volume
//	seamline-io run -- CMD...  in the plugin container: run the plugin's own command and mark its exit
//	seamline-io collect        wait for the plugin to exit, then upload its output
//
// Everything comes from the environment:
//
//	SEAMLINE_IO_DIR          shared directory (default /seamline)
//	SEAMLINE_IO_JOB_URL      fetch: presigned URL of job.json
//	SEAMLINE_IO_OPENAPI_URL  fetch: presigned URL of the OpenAPI document (optional)
//	SEAMLINE_IO_PROXY_URL    fetch: presigned URL of the file holding the plugin's proxy address (optional)
//	SEAMLINE_PROXY_FILE      run: read SEAMLINE_PROXY from this file, then remove it (optional)
//	SEAMLINE_IO_OUT_URL      collect: presigned URL to upload the output archive to
//	SEAMLINE_IO_WAIT_SECONDS collect: how long to wait for the plugin before uploading what there is
//	SEAMLINE_WORK            run: the plugin's work directory, where the exit marker goes
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/juliedavila/seamline/internal/jobio"
)

func main() {
	dir := os.Getenv("SEAMLINE_IO_DIR")
	if dir == "" {
		dir = "/seamline"
	}
	// Plain HTTP is for tests against a local stand-in only.
	allowHTTP := os.Getenv("SEAMLINE_IO_ALLOW_HTTP") == "1"
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "fetch":
		err = jobio.Fetch(dir, os.Getenv("SEAMLINE_IO_JOB_URL"), os.Getenv("SEAMLINE_IO_OPENAPI_URL"), os.Getenv("SEAMLINE_IO_PROXY_URL"), allowHTTP)
	case len(os.Args) >= 3 && os.Args[1] == "run" && os.Args[2] == "--":
		os.Exit(jobio.Run(os.Getenv("SEAMLINE_WORK"), os.Args[3:]))
	case len(os.Args) == 2 && os.Args[1] == "collect":
		wait, _ := strconv.Atoi(os.Getenv("SEAMLINE_IO_WAIT_SECONDS"))
		if wait <= 0 {
			err = errors.New("SEAMLINE_IO_WAIT_SECONDS must be a positive number")
			break
		}
		work := filepath.Join(dir, "work")
		if !jobio.WaitForExit(work, time.Duration(wait)*time.Second) {
			// Upload what there is: a partial output is evidence too. The
			// orchestrator learns the plugin did not exit from the task itself.
			fmt.Fprintln(os.Stderr, "seamline-io: the plugin did not exit in time; uploading what it wrote")
		}
		err = jobio.Collect(work, os.Getenv("SEAMLINE_IO_OUT_URL"), allowHTTP)
	default:
		fmt.Fprintln(os.Stderr, "usage: seamline-io fetch | run -- CMD... | collect")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "seamline-io:", err)
		os.Exit(1)
	}
}
