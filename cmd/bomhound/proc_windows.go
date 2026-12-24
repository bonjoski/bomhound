//go:build windows

package main

import "os/exec"

func configureSyftCmdProcessGroup(_ *exec.Cmd) {
	// WaitDelay bounds pipe draining on Windows.
}
