package crosslang

import (
	"testing"
)

func TestProjectHighOrderIssuesLinuxKernelAndPipelineParity(t *testing.T) {
	ctx := t.Context()

	t.Run("go_unbounded_read_and_unclosed_fd", func(t *testing.T) {
		src := []byte(`package main

import (
	"io"
	"os"
)

func readConfig(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}
`)
		_, _, issues, _ := ObserveHighOrderFile(ctx, "", "config.go", src)
		if !hasHighOrderIssue(issues, SigLinuxUnboundedMemoryOrIO) {
			t.Fatalf("expected %s in ProjectHighOrderIssues, got %+v", SigLinuxUnboundedMemoryOrIO, issues)
		}
		if !hasHighOrderIssue(issues, SigLinuxFDOrResourceLeak) {
			t.Fatalf("expected %s for Go os.Open without Close, got %+v", SigLinuxFDOrResourceLeak, issues)
		}
	})

	t.Run("sysctl_and_nginx_linux_budget", func(t *testing.T) {
		sysctl := []byte("net.ipv4.tcp_tw_recycle = 1\nnet.core.somaxconn = 128\n")
		_, _, issues, _ := ObserveHighOrderFile(ctx, "", "sysctl.conf", sysctl)
		if !hasHighOrderIssue(issues, SigLinuxKernelSysctlRisk) {
			t.Fatalf("expected %s for sysctl.conf, got %+v", SigLinuxKernelSysctlRisk, issues)
		}

		nginx := []byte("worker_rlimit_nofile 1024;\nevents {\n  worker_connections 2048;\n}\n")
		_, _, nginxIssues, _ := ObserveHighOrderFile(ctx, "", "nginx.conf", nginx)
		if !hasHighOrderIssue(nginxIssues, SigLinuxKernelSysctlRisk) {
			t.Fatalf("expected %s for nginx.conf worker_connections > rlimit, got %+v", SigLinuxKernelSysctlRisk, nginxIssues)
		}
	})

	t.Run("pipeline_late_out_of_order_data", func(t *testing.T) {
		py := []byte(`def process_events(events, watermark):
    for ev in events:
        if ev.event_ts < watermark:
            continue
        emit(ev)
`)
		_, _, issues, _ := ObserveHighOrderFile(ctx, "", "ingest.py", py)
		if !hasHighOrderIssue(issues, SigPipeLateOutOfOrderData) {
			t.Fatalf("expected %s in ProjectHighOrderIssues, got %+v", SigPipeLateOutOfOrderData, issues)
		}
	})

	t.Run("dockerfile_cgroup_oom_post_only", func(t *testing.T) {
		df := []byte("FROM alpine:latest\nCMD [\"/app\"]\n")
		_, _, inIssues, _ := ObserveHighOrderFile(ctx, "", "Dockerfile", df)
		if hasHighOrderIssue(inIssues, SigLinuxContainerCgroupOOM) {
			t.Fatalf("unexpected %s in In-Flight ProjectHighOrderIssues: %+v", SigLinuxContainerCgroupOOM, inIssues)
		}
		_, _, postIssues, _ := ObservePostHighOrderFile(ctx, "", "Dockerfile", df)
		if !hasHighOrderIssue(postIssues, SigLinuxContainerCgroupOOM) {
			t.Fatalf("expected %s in Post-Flight ObservePostHighOrderFile, got %+v", SigLinuxContainerCgroupOOM, postIssues)
		}
	})
}

func hasHighOrderIssue(issues []HighOrderIssue, id string) bool {
	for _, iss := range issues {
		if iss.ID == id {
			return true
		}
	}
	return false
}
