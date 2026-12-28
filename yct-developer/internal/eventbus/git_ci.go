package eventbus

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// NormalizeGitOrCI creates a YCTEventEnvelopeV2 for Git hooks (pre-commit / pre-push) or CI gates (ci-gate).
func NormalizeGitOrCI(host, rawEvent, repoRoot, sessionID string) (EnvelopeV2, error) {
	if host != HostGit && host != HostCI {
		return EnvelopeV2{}, fmt.Errorf("expected git or ci host, got %q", host)
	}
	switch rawEvent {
	case "pre-commit", "pre-push", "ci-gate":
	default:
		return EnvelopeV2{}, fmt.Errorf("unsupported git/ci event %q", rawEvent)
	}
	if (host == HostCI) != (rawEvent == "ci-gate") {
		return EnvelopeV2{}, fmt.Errorf("unsupported host/event pair %s/%s", host, rawEvent)
	}
	now := time.Now().UTC()
	sid := strings.TrimSpace(sessionID)
	if len(sid) < 4 {
		sid = host + "-" + rawEvent
	}
	cwd := strings.TrimSpace(repoRoot)
	if cwd == "" {
		cwd = "."
	}
	return EnvelopeV2{
		SchemaVersion: EnvelopeSchemaVersion,
		EventID:       newEventID(host, now),
		ReceivedAt:    now.Format(time.RFC3339),
		Host:          host,
		RawEvent:      rawEvent,
		FSMTrigger:    StateS5PreDeliveryStop,
		SessionID:     sid,
		ContextID:     sid,
		CWD:           cwd,
		TurnIndex:     0,
		TouchedFiles:  []string{},
		HostCapabilities: HostCapabilities{
			SupportsSyncInject:      false,
			SupportsPreToolDeny:     false,
			PreToolDenyReliability:  "unsupported",
			UsesDeferredQueue:       false,
			SupportsPostToolFailure: false,
		},
	}, nil
}

var gitObjectID = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)

// ParsePrePushCommits binds review to Git's local ref updates, without running a push.
func ParsePrePushCommits(raw []byte) ([]string, error) {
	var commits []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 4 || !gitObjectID.MatchString(fields[1]) || !gitObjectID.MatchString(fields[3]) {
			return nil, fmt.Errorf("invalid pre-push ref update")
		}
		id := fields[1]
		if strings.Trim(id, "0") == "" {
			continue
		}
		if !seen[id] {
			commits = append(commits, id)
			seen[id] = true
		}
	}
	return commits, nil
}
