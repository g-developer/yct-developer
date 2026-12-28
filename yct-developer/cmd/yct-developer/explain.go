package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
)

func cmdExplain(args []string) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	id := fs.String("playbook", "", "playbook ID to expand")
	root := fs.String("root", ".", "repository root")
	snapshot := fs.String("snapshot", "", "optional runtime snapshot path")
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return code
	}
	if *id == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "explain requires --playbook <id>")
		return 2
	}
	e, err := fsm.NewEngine(fsm.EngineOptions{RepoRoot: *root, SnapshotPath: *snapshot})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	pb, err := e.ExplainPlaybook(*id)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(pb); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}
