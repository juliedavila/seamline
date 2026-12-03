//go:build unix

package orchestrator

import "syscall"

// openOutputFlags make opening a plugin's file safe: never follow a link in
// the last path element, and never wait for the other end of a pipe.
const openOutputFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
