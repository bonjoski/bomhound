//go:build windows

package main

import "os/exec"

func setKillGroupCancel(_ *exec.Cmd) {}
