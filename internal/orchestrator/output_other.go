//go:build !unix

package orchestrator

// openOutputFlags is empty where the flags do not exist. openOutput still
// refuses anything that is not a regular file once it is open.
const openOutputFlags = 0
