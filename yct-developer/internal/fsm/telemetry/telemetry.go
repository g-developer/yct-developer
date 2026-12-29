package telemetry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
)

// MaxTelemetryRecordBytes bounds one JSONL record, including its newline.
const MaxTelemetryRecordBytes = 4096

// MaxTelemetryFileBytes triggers monthly/size rotation.
const MaxTelemetryFileBytes = 50 * 1024 * 1024

const (
	OutcomeDetected         = "detected"
	OutcomeShown            = "shown"
	OutcomePrevented        = "prevented"
	OutcomeAdopted          = "adopted"
	OutcomeIgnored          = "ignored"
	OutcomeIrrelevant       = "irrelevant"
	OutcomeNAFalsePositive  = "na_false_positive"
	OutcomeBudgetSuppressed = "budget_suppressed"
	OutcomeUnknown          = "unknown"
)

var (
	ErrTelemetryEnum       = errors.New("invalid_enum")
	ErrTelemetryPayload    = errors.New("payload_unavailable")
	ErrTelemetryBudget     = errors.New("budget_exhausted")
	ErrTelemetryLock       = errors.New("lock_timeout")
	ErrTelemetryAccess     = errors.New("log_access")
	ErrTelemetryPermission = errors.New("file_permission")
	ErrTelemetryCorrupt    = errors.New("corrupt_log_tail")
	ErrTelemetryShortWrite = errors.New("short_write")
	ErrTelemetryWrite      = errors.New("log_write")
	ErrTelemetryKey        = errors.New("invalid_key")
	ErrTelemetryKeyIO      = errors.New("key_io")
)

type TelemetryEvent struct {
	TS             string `json:"ts"`
	Host           string `json:"host"`
	SessionHash    string `json:"session_hash"`
	RepoHash       string `json:"repo_hash"`
	KeyGen         uint64 `json:"key_gen"`
	Scope          string `json:"scope"`
	OperationKey   string `json:"operation_key,omitempty"`
	AttemptID      string `json:"attempt_id,omitempty"`
	EventSequence  uint8  `json:"event_sequence,omitempty"`
	Lifecycle      string `json:"lifecycle,omitempty"`
	Display        string `json:"display,omitempty"`
	FSMState       string `json:"fsm_state"`
	RawEvent       string `json:"raw_event"`
	EntityType     string `json:"entity_type,omitempty"`
	EntityID       string `json:"entity_id,omitempty"`
	SceneTag       string `json:"scene_tag,omitempty"`
	Transition     string `json:"transition,omitempty"`
	LatencyMS      int64  `json:"latency_ms"`
	TokenCount     int    `json:"token_count"`
	DegradedReason string `json:"degraded_reason,omitempty"`
	ExitSource     string `json:"exit_source,omitempty"`
	Outcome        string `json:"outcome,omitempty"`
}

// TelemetryIdentity holds raw IDs in memory until the sink can pseudonymize them.
type TelemetryIdentity struct {
	Session   string
	Repo      string
	Operation string
	Attempt   string
}

type TelemetryLogger struct {
	Dir         string
	MaxFileSize int64
	syncedKey   atomic.Pointer[[sha256.Size]byte]
}

func NewTelemetryLogger(stateRoot string) *TelemetryLogger {
	return &TelemetryLogger{
		Dir:         filepath.Join(stateRoot, "telemetry"),
		MaxFileSize: MaxTelemetryFileBytes,
	}
}

func (t *TelemetryLogger) EventsPath() string {
	return filepath.Join(t.Dir, "events.jsonl")
}

// HashIdentifier preserves the legacy AGY display deduplication key.
func HashIdentifier(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:8])
}

type TelemetryTiming struct {
	LockWait     time.Duration
	LockHeld     time.Duration
	LastSequence uint8
	Attempt      TelemetryAttemptBinding
}

type TelemetryAttemptBinding struct {
	TelemetryPartition
	TelemetryAttemptRef
}

type TelemetryDeadlineKey struct{}

// WithTelemetryDeadline applies a host deadline only to telemetry I/O.
func WithTelemetryDeadline(ctx context.Context, deadline time.Time) context.Context {
	return context.WithValue(ctx, TelemetryDeadlineKey{}, deadline)
}

type telemetryBudget struct {
	ctx       context.Context
	admission time.Time
	wait      time.Duration
	timing    TelemetryTiming
}

type telemetryBudgetPolicy struct {
	limit              time.Duration
	capToHostFraction  bool
	defaultDeadline    bool
	attemptBudgetState string
}

var telemetryBudgetPolicies = map[string]telemetryBudgetPolicy{
	eventbus.StateS2ContractTouched: {
		limit:             5 * time.Millisecond,
		capToHostFraction: true,
		defaultDeadline:   true,
	},
	eventbus.StateS3CodingInFlight: {
		limit: 25 * time.Millisecond,
	},
	eventbus.StateS4DebuggingFailure: {
		limit:              200 * time.Millisecond,
		attemptBudgetState: eventbus.StateS3CodingInFlight,
	},
}

func resolveTelemetryBudgetPolicy(state string) telemetryBudgetPolicy {
	if policy, ok := telemetryBudgetPolicies[state]; ok {
		return policy
	}
	return telemetryBudgetPolicy{limit: 200 * time.Millisecond}
}

func newTelemetryBudget(ctx context.Context, state string) *telemetryBudget {
	now := time.Now()
	deadline, _ := ctx.Value(TelemetryDeadlineKey{}).(time.Time)
	if dl, ok := ctx.Deadline(); ok && (deadline.IsZero() || dl.Before(deadline)) {
		deadline = dl
	}
	policy := resolveTelemetryBudgetPolicy(state)
	wait := policy.limit
	if policy.capToHostFraction && !deadline.IsZero() {
		wait = min(wait, deadline.Sub(now)*15/100)
	}
	if policy.defaultDeadline && deadline.IsZero() {
		deadline = now.Add(policy.limit)
	}
	return &telemetryBudget{ctx: ctx, admission: deadline, wait: wait}
}

func (b *telemetryBudget) check() error {
	if b.ctx.Err() != nil || (!b.admission.IsZero() && !time.Now().Before(b.admission)) ||
		b.timing.LockWait >= b.wait {
		return ErrTelemetryBudget
	}
	return nil
}

func (b *telemetryBudget) withLock(path string, mode int, accessErr error, fn func() error) error {
	if err := b.check(); err != nil {
		return err
	}
	lf, err := openPrivateTelemetryFile(path, os.O_CREATE|os.O_RDWR, accessErr)
	if err != nil {
		return err
	}
	defer lf.Close()

	start := time.Now()
	waitDeadline := start.Add(b.wait - b.timing.LockWait)
	if !b.admission.IsZero() && b.admission.Before(waitDeadline) {
		waitDeadline = b.admission
	}
	if !start.Before(waitDeadline) {
		return ErrTelemetryLock
	}
	acquired, err := b.acquireFlockUntil(lf, mode, waitDeadline, start, accessErr)
	if err != nil {
		return err
	}
	defer func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		b.timing.LockHeld += time.Since(acquired)
	}()
	if err := b.check(); err != nil {
		return err
	}
	return fn()
}

func (b *telemetryBudget) acquireFlockUntil(lf *os.File, mode int, waitDeadline, start time.Time, accessErr error) (time.Time, error) {
	for {
		if b.ctx.Err() != nil {
			b.timing.LockWait += time.Since(start)
			return time.Time{}, ErrTelemetryBudget
		}
		if !time.Now().Before(waitDeadline) {
			b.timing.LockWait += time.Since(start)
			return time.Time{}, ErrTelemetryLock
		}
		err := syscall.Flock(int(lf.Fd()), mode|syscall.LOCK_NB)
		if err == nil {
			acquired := time.Now()
			b.timing.LockWait += acquired.Sub(start)
			if !acquired.Before(waitDeadline) {
				if uErr := syscall.Flock(int(lf.Fd()), syscall.LOCK_UN); uErr != nil {
					return time.Time{}, errors.Join(ErrTelemetryLock, uErr)
				}
				return time.Time{}, ErrTelemetryLock
			}
			return acquired, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EINTR) {
			b.timing.LockWait += time.Since(start)
			return time.Time{}, accessErr
		}
		// 留出定时器唤醒的余量，避免在剩余不足时再等待一个调度周期。
		if time.Until(waitDeadline) <= time.Millisecond {
			b.timing.LockWait += time.Since(start)
			return time.Time{}, ErrTelemetryLock
		}
		time.Sleep(250 * time.Microsecond)
	}
}

func openPrivateTelemetryFile(path string, flags int, accessErr error) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if errors.Is(err, syscall.ELOOP) {
		return nil, ErrTelemetryPermission
	}
	if err != nil {
		return nil, accessErr
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, accessErr
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
		!ok || int(stat.Uid) != os.Geteuid() || stat.Nlink != 1 {
		f.Close()
		return nil, ErrTelemetryPermission
	}
	return f, nil
}

// Log accepts events from one hook. Pseudonymization and every append use one
// admission window. No raw identity or caller-supplied digest is serialized.
func (t *TelemetryLogger) Log(ctx context.Context, identity TelemetryIdentity, events ...TelemetryEvent) (TelemetryTiming, error) {
	if len(events) == 0 {
		return TelemetryTiming{}, nil
	}
	if strings.TrimSpace(identity.Session) == "" || strings.TrimSpace(identity.Repo) == "" {
		return TelemetryTiming{}, ErrTelemetryPayload
	}
	valid := filterValidTelemetryEvents(identity, events)
	if len(valid) == 0 {
		return TelemetryTiming{}, ErrTelemetryEnum
	}
	budgetState := resolveTelemetryLogBudgetState(events[0].FSMState, identity.Attempt)
	budget := newTelemetryBudget(ctx, budgetState)
	err := t.log(budget, identity, valid)
	if len(valid) != len(events) {
		err = errors.Join(ErrTelemetryEnum, err)
	}
	return budget.timing, err
}

func filterValidTelemetryEvents(identity TelemetryIdentity, events []TelemetryEvent) []TelemetryEvent {
	host, state := events[0].Host, events[0].FSMState
	valid := make([]TelemetryEvent, 0, len(events))
	for _, event := range events {
		if event.Host == host && event.FSMState == state && validTelemetryEvent(event) &&
			validLifecycleEvent(identity, event) {
			valid = append(valid, event)
		}
	}
	return valid
}

func resolveTelemetryLogBudgetState(state, attempt string) string {
	if attempt != "" {
		if policy := resolveTelemetryBudgetPolicy(state); policy.attemptBudgetState != "" {
			return policy.attemptBudgetState
		}
	}
	return state
}

type telemetryLogMeta struct {
	session   string
	repo      string
	operation string
	attempt   string
	epoch     TelemetryEpoch
}

func (t *TelemetryLogger) log(b *telemetryBudget, identity TelemetryIdentity, events []TelemetryEvent) error {
	meta, err := prepareTelemetryLogBatch(t, b, identity, events)
	if err != nil {
		return err
	}
	return b.withLock(t.EventsPath()+".lock", syscall.LOCK_EX, ErrTelemetryAccess, func() error {
		return writeTelemetryBatchLocked(t, b, meta, events)
	})
}

func prepareTelemetryLogBatch(t *TelemetryLogger, b *telemetryBudget, identity TelemetryIdentity, events []TelemetryEvent) (telemetryLogMeta, error) {
	if t == nil || strings.TrimSpace(t.Dir) == "" {
		return telemetryLogMeta{}, ErrTelemetryAccess
	}
	if err := prepareTelemetryDir(filepath.Dir(t.Dir), ErrTelemetryAccess); err != nil {
		return telemetryLogMeta{}, err
	}
	if err := prepareTelemetryDir(t.Dir, ErrTelemetryAccess); err != nil {
		return telemetryLogMeta{}, err
	}
	key, err := t.telemetryKey(b, false)
	if err != nil {
		return telemetryLogMeta{}, err
	}
	host := events[0].Host
	meta := telemetryLogMeta{
		session: key.digest(host, TelemetrySession, identity.Session),
		repo:    key.digest(host, TelemetryRepo, identity.Repo),
		epoch:   key.epoch(),
	}
	if identity.Operation != "" {
		meta.operation = key.digest(host, TelemetryOperation, identity.Operation)
	}
	if identity.Attempt != "" {
		meta.attempt = key.digest(host, TelemetryAttempt, identity.Attempt)
	}
	if events[0].Lifecycle != "" {
		b.timing.Attempt = TelemetryAttemptBinding{
			TelemetryPartition:  TelemetryPartition{TelemetryEpoch: meta.epoch, Host: host},
			TelemetryAttemptRef: TelemetryAttemptRef{OperationKey: meta.operation, AttemptID: meta.attempt},
		}
	}
	return meta, nil
}

func writeTelemetryBatchLocked(t *TelemetryLogger, b *telemetryBudget, meta telemetryLogMeta, events []TelemetryEvent) error {
	var buf bytes.Buffer
	buf.Grow(512)
	for _, event := range events {
		if err := encodeAndAppendTelemetryEvent(t, b, &buf, meta, event); err != nil {
			return err
		}
	}
	return nil
}

func encodeAndAppendTelemetryEvent(t *TelemetryLogger, b *telemetryBudget, buf *bytes.Buffer, meta telemetryLogMeta, event TelemetryEvent) error {
	now := time.Now().UTC()
	event.TS = now.Format(time.RFC3339)
	event.SessionHash = meta.session
	event.RepoHash = meta.repo
	event.KeyGen = meta.epoch.KeyGen
	event.Scope = meta.epoch.Scope
	event.OperationKey = meta.operation
	event.AttemptID = ""
	if event.Lifecycle != "" {
		event.AttemptID = meta.attempt
		event.TS = now.Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(event)
	if err != nil || len(line)+1 > MaxTelemetryRecordBytes {
		return ErrTelemetryPayload
	}
	buf.Reset()
	buf.Write(line)
	buf.WriteByte('\n')
	if err := appendTelemetryRecordLocked(t, b, now, buf.Bytes()); err != nil {
		return err
	}
	if event.Lifecycle != "" {
		b.timing.LastSequence = event.EventSequence
	}
	return nil
}

func appendTelemetryRecordLocked(t *TelemetryLogger, b *telemetryBudget, now time.Time, line []byte) error {
	if err := rotateTelemetryLocked(t, b, now); err != nil {
		return err
	}
	f, err := openPrivateTelemetryFile(t.EventsPath(), os.O_CREATE|os.O_RDWR|os.O_APPEND, ErrTelemetryAccess)
	if err != nil {
		return err
	}
	writeErr := appendTelemetryLine(b, f, line)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return ErrTelemetryWrite
	}
	return nil
}

func appendTelemetryLine(b *telemetryBudget, f *os.File, line []byte) error {
	info, err := f.Stat()
	if err != nil {
		return ErrTelemetryAccess
	}
	if err := checkTelemetryTail(f, info.Size()); err != nil {
		return err
	}
	if err := b.check(); err != nil {
		return err
	}
	n, err := f.Write(line)
	if n == len(line) && err == nil {
		return nil
	}
	return rollbackPartialTelemetryWrite(f, info.Size(), n, len(line), err)
}

func rollbackPartialTelemetryWrite(f *os.File, prevSize int64, written, expected int, err error) error {
	writeErr := ErrTelemetryWrite
	if written != expected && (written > 0 || err == nil || errors.Is(err, io.ErrShortWrite)) {
		writeErr = ErrTelemetryShortWrite
	}
	if written > 0 && f.Truncate(prevSize) != nil {
		return errors.Join(writeErr, ErrTelemetryCorrupt)
	}
	return writeErr
}

func checkTelemetryTail(f *os.File, size int64) error {
	if size == 0 {
		return nil
	}
	tail := make([]byte, min(size, MaxTelemetryRecordBytes+1))
	if _, err := f.ReadAt(tail, size-int64(len(tail))); err != nil {
		return ErrTelemetryAccess
	}
	if tail[len(tail)-1] != '\n' {
		return ErrTelemetryCorrupt
	}
	record := tail[:len(tail)-1]
	if i := bytes.LastIndexByte(record, '\n'); i >= 0 {
		record = record[i+1:]
	} else if size > MaxTelemetryRecordBytes {
		return ErrTelemetryCorrupt
	}
	record = bytes.TrimSpace(record)
	if len(record) == 0 || record[0] != '{' || !json.Valid(record) {
		return ErrTelemetryCorrupt
	}
	return nil
}

func (t *TelemetryLogger) RotateIfNeeded(now time.Time) error {
	if t == nil || strings.TrimSpace(t.Dir) == "" {
		return ErrTelemetryAccess
	}
	if err := prepareTelemetryDir(t.Dir, ErrTelemetryAccess); err != nil {
		return err
	}
	b := newTelemetryBudget(context.Background(), "")
	return b.withLock(t.EventsPath()+".lock", syscall.LOCK_EX, ErrTelemetryAccess, func() error {
		return rotateTelemetryLocked(t, b, now)
	})
}

func rotateTelemetryLocked(t *TelemetryLogger, b *telemetryBudget, now time.Time) error {
	path := t.EventsPath()
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return b.check()
	}
	if err != nil {
		return ErrTelemetryAccess
	}
	maxSize := t.MaxFileSize
	if maxSize <= 0 {
		maxSize = MaxTelemetryFileBytes
	}
	monthChanged := info.ModTime().UTC().Format("2006-01") != now.UTC().Format("2006-01")
	if info.Size() <= maxSize && !monthChanged {
		return b.check()
	}
	return archiveTelemetryFile(t, b, path, info.Size(), now)
}

func archiveTelemetryFile(t *TelemetryLogger, b *telemetryBudget, path string, size int64, now time.Time) error {
	f, err := openPrivateTelemetryFile(path, os.O_RDONLY, ErrTelemetryAccess)
	if err != nil {
		return err
	}
	err = checkTelemetryTail(f, size)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return ErrTelemetryAccess
	}
	archiveName := fmt.Sprintf("events-%s-%d.jsonl", now.UTC().Format("2006-01"), now.UTC().UnixNano())
	archive := filepath.Join(t.Dir, archiveName)
	if _, err := os.Lstat(archive); !os.IsNotExist(err) {
		return ErrTelemetryAccess
	}
	if err := b.check(); err != nil {
		return err
	}
	if err := os.Rename(path, archive); err != nil {
		return ErrTelemetryAccess
	}
	return nil
}
