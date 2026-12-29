package infra

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

type sysctlRuleFunc func(relPath, raw, trim, key string, ln, val int) *protocol.HighLevelSignal

var sysctlValidators = map[string]sysctlRuleFunc{
	"net.ipv4.tcp_tw_recycle": func(relPath, raw, trim, key string, ln, val int) *protocol.HighLevelSignal {
		if val == 0 {
			return nil
		}
		return &protocol.HighLevelSignal{
			SignalID: protocol.SigLinuxKernelSysctlRisk, Domain: protocol.DomainLinuxSystem, AdapterKind: string(protocol.InfraSysctl),
			File: relPath, SectionOrSymbol: key, LineStart: ln, LineEnd: ln,
			Severity: "block", Confidence: "high", Snippet: trim,
			Capability:      "sysctl-deprecated-tcp-tw-recycle",
			Detail:          "net.ipv4.tcp_tw_recycle=1 drops SYN packets from clients behind NAT and was removed in Linux 4.12+",
			SuggestedAction: "Remove net.ipv4.tcp_tw_recycle or set it to 0; use tcp_tw_reuse=1 only for outbound client sockets.",
			SysctlTCPTimeWaitRecycle: &protocol.SysctlTCPTimeWaitRecycleDeclaration{
				DeclaredTCPTimeWaitRecycle: val,
				Anchor:                     archfacts.Anchor{File: relPath, Line: ln, Column: strings.Index(raw, key) + 1},
			},
		}
	},
	"net.ipv4.tcp_syncookies": func(relPath, _, trim, key string, ln, val int) *protocol.HighLevelSignal {
		if val != 0 {
			return nil
		}
		return &protocol.HighLevelSignal{
			SignalID: protocol.SigLinuxKernelSysctlRisk, Domain: protocol.DomainLinuxSystem, AdapterKind: string(protocol.InfraSysctl),
			File: relPath, SectionOrSymbol: key, LineStart: ln, LineEnd: ln,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Detail:          "net.ipv4.tcp_syncookies=0 disables SYN flood protection on high-load network servers",
			SuggestedAction: "Set net.ipv4.tcp_syncookies = 1.",
		}
	},
	"net.core.somaxconn": func(relPath, _, trim, key string, ln, val int) *protocol.HighLevelSignal {
		if val >= 1024 {
			return nil
		}
		return &protocol.HighLevelSignal{
			SignalID: protocol.SigLinuxKernelSysctlRisk, Domain: protocol.DomainLinuxSystem, AdapterKind: string(protocol.InfraSysctl),
			File: relPath, SectionOrSymbol: key, LineStart: ln, LineEnd: ln,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Detail:          "net.core.somaxconn=" + strconv.Itoa(val) + " (<1024) caps TCP accept queue and causes silent connection drops under bursts",
			SuggestedAction: "Raise net.core.somaxconn (e.g. >= 4096) alongside application listen backlog.",
		}
	},
	"fs.file-max": func(relPath, _, trim, key string, ln, val int) *protocol.HighLevelSignal {
		if val >= 65536 {
			return nil
		}
		return &protocol.HighLevelSignal{
			SignalID: protocol.SigLinuxKernelSysctlRisk, Domain: protocol.DomainLinuxSystem, AdapterKind: string(protocol.InfraSysctl),
			File: relPath, SectionOrSymbol: key, LineStart: ln, LineEnd: ln,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Detail:          "fs.file-max=" + strconv.Itoa(val) + " (<65536) risks EMFILE/ENFILE file descriptor exhaustion on network hosts",
			SuggestedAction: "Increase fs.file-max and per-service LimitNOFILE ulimits.",
		}
	},
	"vm.swappiness": func(relPath, raw, trim, key string, ln, val int) *protocol.HighLevelSignal {
		if val <= 60 {
			return nil
		}
		return &protocol.HighLevelSignal{
			SignalID: protocol.SigLinuxKernelSysctlRisk, Domain: protocol.DomainLinuxSystem, AdapterKind: string(protocol.InfraSysctl),
			File: relPath, SectionOrSymbol: key, LineStart: ln, LineEnd: ln,
			Severity: "advisory", Confidence: "high", Snippet: trim,
			Detail:           "vm.swappiness=" + strconv.Itoa(val) + " (>60) encourages aggressive swapping, causing latency tail spikes on latency-sensitive services",
			SuggestedAction:  "Lower vm.swappiness (e.g. 1-10) for low-latency backend/database hosts.",
			Capability:       "sysctl-swappiness-context",
			SysctlSwappiness: &protocol.SysctlSwappinessDeclaration{Value: int64(val), Anchor: archfacts.Anchor{File: relPath, Line: ln, Column: strings.Index(raw, key) + 1}},
		}
	},
}

func AnalyzeSysctlConf(relPath string, src []byte) []protocol.HighLevelSignal {
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	var signals []protocol.HighLevelSignal
	for i, raw := range lines {
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		parts := strings.SplitN(trim, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		validator := sysctlValidators[key]
		if validator == nil {
			continue
		}
		val, numErr := strconv.Atoi(strings.TrimSpace(parts[1]))
		if numErr != nil {
			continue
		}
		if sig := validator(relPath, raw, trim, key, i+1, val); sig != nil {
			signals = append(signals, *sig)
		}
	}
	return signals
}
