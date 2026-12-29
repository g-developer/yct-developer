package telemetry

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
)

type TelemetryAttemptRef struct {
	OperationKey string `json:"operation_key"`
	AttemptID    string `json:"attempt_id"`
}

type TelemetryOpportunity struct {
	TelemetryPartition
	TelemetryAttemptRef
	RawEvent string    `json:"raw_event"`
	TS       time.Time `json:"ts"`
}

type TelemetryPartition struct {
	TelemetryEpoch
	Host string `json:"host"`
}

// LabelOpportunity prepares a record before the driver dispatches the callback.
// The caller keeps it independently of the sink and submits it in its audit window.
func (t *TelemetryLogger) LabelOpportunity(ctx context.Context, host, repo, session, nativeID, rawEvent, deliveryID string) (TelemetryOpportunity, error) {
	if !telemetryEditHost(host) || !telemetryEditCallback(rawEvent) {
		return TelemetryOpportunity{}, ErrTelemetryEnum
	}
	if strings.TrimSpace(repo) == "" {
		return TelemetryOpportunity{}, ErrTelemetryPayload
	}
	root, err := filepath.Abs(repo)
	if err != nil {
		return TelemetryOpportunity{}, ErrTelemetryPayload
	}
	identity := telemetryEditIDs(TelemetryIdentity{Session: session, Repo: root}, nativeID, rawEvent, deliveryID)
	if identity.Attempt == "" || session == host+"-default-session" {
		return TelemetryOpportunity{}, ErrTelemetryPayload
	}
	key, err := t.telemetryKey(newTelemetryBudget(ctx, ""), false)
	if err != nil {
		return TelemetryOpportunity{}, err
	}
	return TelemetryOpportunity{
		TelemetryPartition: TelemetryPartition{TelemetryEpoch: key.epoch(), Host: host},
		TelemetryAttemptRef: TelemetryAttemptRef{
			OperationKey: key.digest(host, TelemetryOperation, identity.Operation),
			AttemptID:    key.digest(host, TelemetryAttempt, identity.Attempt),
		},
		TS: time.Now().UTC(), RawEvent: rawEvent,
	}, nil
}

const (
	TelemetryObserved  = "observed"
	TelemetryCompleted = "completed"
	displayUnknown     = "display_unknown"
	displayDeferred    = "display_deferred"
)

type telemetryAttemptContextKey struct{}

// WithTelemetryAttempt supplies a delivery identifier from an independent host
// or replay driver. Hooks without one use the native operation and callback.
func WithTelemetryAttempt(ctx context.Context, deliveryID string) context.Context {
	return context.WithValue(ctx, telemetryAttemptContextKey{}, deliveryID)
}

func TelemetryAttemptFrom(ctx context.Context) string {
	attempt, _ := ctx.Value(telemetryAttemptContextKey{}).(string)
	return attempt
}

func telemetryEditHost(host string) bool {
	return host == eventbus.HostAGY || host == eventbus.HostClaude || host == eventbus.HostCodex
}

func telemetryEditCallback(rawEvent string) bool {
	return rawEvent == "PreToolUse" || rawEvent == "PostToolUse" || rawEvent == "PostToolUseFailure"
}

func EditTelemetryIdentity(base TelemetryIdentity, env eventbus.EnvelopeV2, deliveryID string) TelemetryIdentity {
	if !telemetryEditHost(env.Host) || !telemetryEditCallback(env.RawEvent) || env.ToolCallID == nil ||
		env.InheritedToolCallID || env.ToolName == nil ||
		(!ExactEditTool(*env.ToolName) && env.UnknownEditTool == "") {
		return base
	}
	return telemetryEditIDs(base, *env.ToolCallID, env.RawEvent, deliveryID)
}

func telemetryEditIDs(base TelemetryIdentity, nativeID, rawEvent, deliveryID string) TelemetryIdentity {
	if strings.TrimSpace(nativeID) == "" || strings.TrimSpace(base.Session) == "" || base.Repo == "" {
		return base
	}
	base.Operation = fmt.Sprintf("%d:%s%d:%s%s", len(base.Repo), base.Repo, len(base.Session), base.Session, nativeID)
	base.Attempt = fmt.Sprintf("%d:%s%d:%s%s", len(base.Operation), base.Operation, len(rawEvent), rawEvent, deliveryID)
	return base
}

func EditLifecycleEvent(env eventbus.EnvelopeV2, deferred bool) TelemetryEvent {
	row := TelemetryEvent{
		Host: env.Host, FSMState: env.FSMTrigger, RawEvent: env.RawEvent,
		Lifecycle: TelemetryObserved, EventSequence: 1, Display: displayUnknown,
	}
	if env.UnknownEditTool != "" {
		row.DegradedReason = "unknown_edit_tool"
	}
	if env.Host == eventbus.HostAGY && deferred {
		row.Display = displayDeferred
	}
	return row
}

func validLifecycleEvent(identity TelemetryIdentity, event TelemetryEvent) bool {
	if event.Lifecycle == "" {
		return event.EventSequence == 0 && event.Display == ""
	}
	if !validLifecycleEnvelope(identity, event) || !validLifecycleRawState(event.RawEvent, event.FSMState) {
		return false
	}
	if event.Lifecycle == TelemetryObserved {
		return event.EventSequence == 1
	}
	if event.Lifecycle == TelemetryCompleted {
		return event.EventSequence == 2 && event.RawEvent == "PostToolUse" &&
			event.FSMState == eventbus.StateS3CodingInFlight && event.DegradedReason == ""
	}
	return false
}

func validLifecycleEnvelope(identity TelemetryIdentity, event TelemetryEvent) bool {
	if identity.Operation == "" || identity.Attempt == "" || !telemetryEditHost(event.Host) ||
		!telemetryEditCallback(event.RawEvent) || event.Outcome != "" || event.EntityType != "" {
		return false
	}
	return event.Display == displayUnknown || (event.Display == displayDeferred && event.Host == eventbus.HostAGY)
}

func validLifecycleRawState(rawEvent, fsmState string) bool {
	switch rawEvent {
	case "PreToolUse":
		return fsmState == eventbus.StateS2ContractTouched
	case "PostToolUse":
		return fsmState == eventbus.StateS3CodingInFlight || fsmState == eventbus.StateS4DebuggingFailure
	case "PostToolUseFailure":
		return fsmState == eventbus.StateS4DebuggingFailure
	default:
		return true
	}
}

// ExactEditTool reports whether name is a recognized direct file-edit tool.
func ExactEditTool(name string) bool {
	switch strings.ToLower(name) {
	case "write", "edit", "multiedit", "write_file", "edit_file", "write_to_file", "replace_file_content", "multi_replace_file_content", "apply_patch":
		return true
	}
	return false
}
