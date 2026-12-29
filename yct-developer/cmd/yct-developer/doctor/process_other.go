//go:build !unix

package doctor

import "os/exec"

func doctorProcessGroup(*exec.Cmd) func() { return func() {} }
