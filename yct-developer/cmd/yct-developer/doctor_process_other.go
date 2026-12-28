//go:build !unix

package main

import "os/exec"

func doctorProcessGroup(*exec.Cmd) func() { return func() {} }
