package telemetry

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"
)

// TelemetryReconcileInput selects one host, key epoch and half-open time window.
// Opportunities and results come from the independent driver or auditor.
type TelemetryReconcileInput struct {
	TelemetryPartition
	WindowStart   time.Time              `json:"window_start"`
	WindowEnd     time.Time              `json:"window_end"`
	Opportunities []TelemetryOpportunity `json:"opportunities"`
	Results       []TelemetryReceipt     `json:"results"`
}

// TelemetryReceipt attests that the auditor reconciled the same committed edit.
// SinkWriteFailed records a failure reported independently of the JSONL copy.
type TelemetryReceipt struct {
	TelemetryPartition
	TelemetryAttemptRef
	TS              time.Time `json:"ts"`
	EventSequence   uint8     `json:"event_sequence"`
	SinkWriteFailed bool      `json:"sink_write_failed"`
}

type TelemetryReconcileReport struct {
	TelemetryPartition
	WindowStart      time.Time                    `json:"window_start"`
	WindowEnd        time.Time                    `json:"window_end"`
	Status           string                       `json:"status"`
	Issued           int                          `json:"issued"`
	UnmatchedEvents  int                          `json:"unmatched_events"`
	UnmatchedResults int                          `json:"unmatched_results"`
	DamagedRows      int                          `json:"damaged_rows"`
	Attempts         []TelemetryReconciledAttempt `json:"attempts"`
}

type TelemetryReconciledAttempt struct {
	TelemetryAttemptRef
	Status      string `json:"status"`
	LogSequence uint8  `json:"log_sequence"`
	Observed    bool   `json:"observed"`
	Completed   bool   `json:"completed"`
	Reconciled  bool   `json:"reconciled"`
}

type telemetryAuditAttempt struct {
	TelemetryOpportunity
	last       time.Time
	sequence   uint8
	receipt    *TelemetryReceipt
	conflict   bool
	replay     bool
	outOfOrder bool
}

func validTelemetryHex(value string, bytes int) bool {
	if len(value) != 2*bytes || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (ref TelemetryAttemptRef) valid() bool {
	return validTelemetryHex(ref.OperationKey, 32) && validTelemetryHex(ref.AttemptID, 32)
}

func (input TelemetryReconcileInput) contains(ts time.Time) bool {
	return !ts.Before(input.WindowStart) && ts.Before(input.WindowEnd)
}

// ReconcileTelemetry reads only explicitly selected logs in chronological file
// order. A missing log can be represented by an empty list.
func ReconcileTelemetry(ctx context.Context, input TelemetryReconcileInput, paths []string) (TelemetryReconcileReport, error) {
	report := TelemetryReconcileReport{
		TelemetryPartition: input.TelemetryPartition,
		WindowStart:        input.WindowStart, WindowEnd: input.WindowEnd,
		Status: "inestimable", Attempts: []TelemetryReconciledAttempt{},
	}
	if !validReconcileInputHeader(input) {
		return report, ErrTelemetryPayload
	}
	attempts, ordered, ok := buildAuditAttempts(input)
	if !ok {
		return report, ErrTelemetryPayload
	}
	if !attachAuditReceipts(input, attempts, &report) {
		return report, ErrTelemetryPayload
	}
	for _, path := range paths {
		if err := readTelemetryAuditLog(ctx, path, func(line []byte) {
			report.acceptLine(input, attempts, line)
		}); err != nil {
			return report, err
		}
	}

	report.Issued = len(attempts)
	if report.Issued > 0 {
		report.Status = "estimated"
	}
	report.Attempts = make([]TelemetryReconciledAttempt, 0, len(ordered))
	for _, attempt := range ordered {
		report.Attempts = append(report.Attempts, attempt.result())
	}
	return report, nil
}

func validReconcileInputHeader(input TelemetryReconcileInput) bool {
	return telemetryEditHost(input.Host) && input.KeyGen != 0 && validTelemetryHex(input.Scope, 16) &&
		!input.WindowStart.IsZero() && input.WindowStart.Before(input.WindowEnd)
}

func buildAuditAttempts(input TelemetryReconcileInput) (map[string]*telemetryAuditAttempt, []*telemetryAuditAttempt, bool) {
	attempts := make(map[string]*telemetryAuditAttempt, len(input.Opportunities))
	ordered := make([]*telemetryAuditAttempt, 0, len(input.Opportunities))
	for _, opportunity := range input.Opportunities {
		if opportunity.TelemetryPartition != input.TelemetryPartition ||
			!opportunity.valid() || !input.contains(opportunity.TS) || !telemetryEditCallback(opportunity.RawEvent) {
			return nil, nil, false
		}
		if prior := attempts[opportunity.AttemptID]; prior != nil {
			prior.conflict = true
			continue
		}
		attempt := &telemetryAuditAttempt{TelemetryOpportunity: opportunity, last: opportunity.TS}
		attempts[opportunity.AttemptID] = attempt
		ordered = append(ordered, attempt)
	}
	return attempts, ordered, true
}

func attachAuditReceipts(input TelemetryReconcileInput, attempts map[string]*telemetryAuditAttempt, report *TelemetryReconcileReport) bool {
	for _, receipt := range input.Results {
		if receipt.TelemetryPartition != input.TelemetryPartition || !receipt.valid() || !input.contains(receipt.TS) {
			return false
		}
		attempt := attempts[receipt.AttemptID]
		if attempt == nil {
			report.UnmatchedResults++
			continue
		}
		if attempt.receipt != nil || receipt.OperationKey != attempt.OperationKey || receipt.EventSequence != 3 ||
			receipt.TS.Before(attempt.TS) || attempt.RawEvent != "PostToolUse" {
			attempt.conflict = true
			continue
		}
		attempt.receipt = &receipt
	}
	return true
}

func (report *TelemetryReconcileReport) acceptLine(input TelemetryReconcileInput, attempts map[string]*telemetryAuditAttempt, line []byte) {
	row, ts, ok := report.parseAuditRow(input, line)
	if !ok {
		return
	}
	ref := TelemetryAttemptRef{OperationKey: row.OperationKey, AttemptID: row.AttemptID}
	identity := TelemetryIdentity{Operation: row.OperationKey, Attempt: row.AttemptID}
	attempt := attempts[row.AttemptID]
	if !ref.valid() || !validTelemetryEvent(row) || !validLifecycleEvent(identity, row) {
		report.DamagedRows++
		if attempt != nil {
			attempt.conflict = true
		}
		return
	}
	if attempt == nil {
		report.UnmatchedEvents++
		return
	}
	attempt.accept(row, ts)
}

func (report *TelemetryReconcileReport) parseAuditRow(input TelemetryReconcileInput, line []byte) (TelemetryEvent, time.Time, bool) {
	var row TelemetryEvent
	if json.Unmarshal(line, &row) != nil {
		report.DamagedRows++
		return TelemetryEvent{}, time.Time{}, false
	}
	if row.Lifecycle == "" || row.Host != input.Host || row.Scope != input.Scope || row.KeyGen != input.KeyGen {
		return TelemetryEvent{}, time.Time{}, false
	}
	ts, err := time.Parse(time.RFC3339Nano, row.TS)
	if err != nil {
		report.DamagedRows++
		return TelemetryEvent{}, time.Time{}, false
	}
	if !input.contains(ts) {
		return TelemetryEvent{}, time.Time{}, false
	}
	return row, ts, true
}

func (a *telemetryAuditAttempt) accept(row TelemetryEvent, ts time.Time) {
	if row.OperationKey != a.OperationKey || row.RawEvent != a.RawEvent {
		a.conflict = true
		return
	}
	if ts.Before(a.last) {
		a.outOfOrder = true
		return
	}
	if row.EventSequence <= a.sequence {
		a.replay = true
		return
	}
	if row.EventSequence != a.sequence+1 {
		a.outOfOrder = true
		return
	}
	a.sequence, a.last = row.EventSequence, ts
}

func (a *telemetryAuditAttempt) result() TelemetryReconciledAttempt {
	result := TelemetryReconciledAttempt{TelemetryAttemptRef: a.TelemetryAttemptRef, LogSequence: a.sequence}
	if a.conflict {
		result.Status = "conflicting_attempt"
		return result
	}
	if a.replay {
		result.Status = "replayed"
		return result
	}
	if a.outOfOrder || (a.receipt != nil && a.receipt.TS.Before(a.last)) {
		result.Status = "out_of_order"
		return result
	}
	result.Observed = a.sequence >= 1
	result.Completed = a.sequence == 2
	result.Status, result.Observed, result.Completed, result.Reconciled = resolveReconcileOutcome(a.receipt, result.Observed, result.Completed)
	return result
}

func resolveReconcileOutcome(receipt *TelemetryReceipt, observed, completed bool) (string, bool, bool, bool) {
	if receipt != nil && receipt.SinkWriteFailed {
		return "reconciled_write_failed", true, true, true
	}
	if completed && receipt != nil {
		return "reconciled", observed, completed, true
	}
	if completed {
		return "completed_unreconciled", observed, completed, false
	}
	if receipt != nil {
		return "unverified_receipt", observed, completed, false
	}
	if observed {
		return "observed_uncompleted", observed, completed, false
	}
	return "missing", observed, completed, false
}

func readTelemetryAuditLog(ctx context.Context, path string, visit func([]byte)) error {
	f, err := openPrivateTelemetryFile(path, os.O_RDONLY, ErrTelemetryAccess)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return ErrTelemetryAccess
	}
	reader := bufio.NewReaderSize(io.NewSectionReader(f, 0, info.Size()), MaxTelemetryRecordBytes)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := reader.ReadSlice('\n')
		if err == nil {
			visit(line)
			continue
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			visit(nil)
			if err := drainOversizedTelemetryLine(ctx, reader); err != nil {
				return err
			}
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(line) != 0 {
				visit(nil)
			}
			return nil
		}
		return ErrTelemetryAccess
	}
}

func drainOversizedTelemetryLine(ctx context.Context, reader *bufio.Reader) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := reader.ReadSlice('\n')
		if !errors.Is(err, bufio.ErrBufferFull) {
			if err != nil && !errors.Is(err, io.EOF) {
				return ErrTelemetryAccess
			}
			return nil
		}
	}
}
