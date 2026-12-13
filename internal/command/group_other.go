//go:build !linux

package command

import "os/exec"

func configure(cmd *exec.Cmd) {}
