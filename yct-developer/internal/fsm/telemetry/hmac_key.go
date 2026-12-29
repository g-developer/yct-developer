package telemetry

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	telemetryKeyName = ".telemetry_hmac_key.json"
	telemetryKeyLock = ".telemetry_hmac_key.lock"
)

type TelemetryDomain string

const (
	TelemetrySession   TelemetryDomain = "session"
	TelemetryRepo      TelemetryDomain = "repo"
	TelemetryOperation TelemetryDomain = "operation"
	TelemetryAttempt   TelemetryDomain = "attempt"
)

type TelemetryEpoch struct {
	KeyGen uint64 `json:"key_gen"`
	Scope  string `json:"scope"`
}

type TelemetryDigest struct {
	TelemetryEpoch
	Digest string `json:"digest"`
}

type telemetryKey struct {
	telemetryKeyFile
	secret     []byte
	localScope string
	machine    string
}

type telemetryKeyFile struct {
	Gen            uint64    `json:"key_gen"`
	KeyB64         string    `json:"key_b64"`
	CreatedAt      time.Time `json:"created_at"`
	MachineScopeID string    `json:"machine_scope_id"`
}

func (k telemetryKey) commitment(root string) [sha256.Size]byte {
	var epoch [8]byte
	binary.BigEndian.PutUint64(epoch[:], k.Gen)
	h := sha256.New()
	h.Write(k.secret)
	io.WriteString(h, k.localScope)
	h.Write(epoch[:])
	io.WriteString(h, root)
	return [sha256.Size]byte(h.Sum(nil))
}

func (k telemetryKey) epoch() TelemetryEpoch {
	return TelemetryEpoch{KeyGen: k.Gen, Scope: k.localScope}
}

func (k telemetryKey) digest(host string, domain TelemetryDomain, raw string) string {
	mac := hmac.New(sha256.New, k.secret)
	fmt.Fprintf(mac, "yct-telemetry-v1\x00%s\x00%s\x00%s\x00%d\x00%s\x00%s",
		host, k.machine, k.localScope, k.Gen, domain, raw)
	return hex.EncodeToString(mac.Sum(nil))
}

// ScopedDigest provides the same pseudonymization for local batch consumers.
// Hot hooks should pass raw IDs to Log so both locks share its budget.
func (t *TelemetryLogger) ScopedDigest(ctx context.Context, host string, domain TelemetryDomain, raw string) (TelemetryDigest, TelemetryTiming, error) {
	if !validTelemetryHost(host) || (domain != TelemetrySession && domain != TelemetryRepo &&
		domain != TelemetryOperation && domain != TelemetryAttempt) {
		return TelemetryDigest{}, TelemetryTiming{}, ErrTelemetryEnum
	}
	if strings.TrimSpace(raw) == "" {
		return TelemetryDigest{}, TelemetryTiming{}, ErrTelemetryPayload
	}
	b := newTelemetryBudget(ctx, "")
	key, err := t.telemetryKey(b, false)
	if err != nil {
		return TelemetryDigest{}, b.timing, err
	}
	return TelemetryDigest{TelemetryEpoch: key.epoch(), Digest: key.digest(host, domain, raw)}, b.timing, nil
}

// RotateKey explicitly replaces an existing key in an isolated local state root.
func (t *TelemetryLogger) RotateKey(ctx context.Context) (TelemetryEpoch, error) {
	key, err := t.telemetryKey(newTelemetryBudget(ctx, ""), true)
	if err != nil {
		return TelemetryEpoch{}, err
	}
	return key.epoch(), nil
}

func (t *TelemetryLogger) telemetryKey(b *telemetryBudget, rotate bool) (telemetryKey, error) {
	if t == nil || strings.TrimSpace(t.Dir) == "" {
		return telemetryKey{}, ErrTelemetryKeyIO
	}
	root := filepath.Dir(t.Dir)
	if err := prepareTelemetryDir(root, ErrTelemetryKeyIO); err != nil {
		return telemetryKey{}, err
	}
	path := filepath.Join(root, telemetryKeyName)
	lock := filepath.Join(root, telemetryKeyLock)

	var key telemetryKey
	var err error
	if !rotate {
		key, err = readSharedTelemetryKey(t, b, root, path, lock)
	}
	if rotate || errors.Is(err, os.ErrNotExist) {
		key, err = publishTelemetryKey(t, b, root, path, lock, rotate)
	}
	if err != nil {
		return telemetryKey{}, err
	}
	if !rotate {
		key.machine, err = os.Hostname()
		if err != nil || key.machine == "" {
			return telemetryKey{}, ErrTelemetryKeyIO
		}
	}
	return key, nil
}

func readSharedTelemetryKey(t *TelemetryLogger, b *telemetryBudget, root, path, lock string) (telemetryKey, error) {
	var key telemetryKey
	err := b.withLock(lock, syscall.LOCK_SH, ErrTelemetryKeyIO, func() error {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return os.ErrNotExist
		} else if err != nil {
			return ErrTelemetryKeyIO
		}
		var err error
		key, err = readTelemetryKey(path)
		if err != nil {
			return err
		}
		return syncLoadedKey(t, b, root, key)
	})
	return key, err
}

func publishTelemetryKey(t *TelemetryLogger, b *telemetryBudget, root, path, lock string, rotate bool) (telemetryKey, error) {
	var key telemetryKey
	created := false
	err := b.withLock(lock, syscall.LOCK_EX, ErrTelemetryKeyIO, func() error {
		var err error
		key, created, err = updateTelemetryKey(b, root, path, rotate)
		if err == nil && created {
			commitment := key.commitment(root)
			t.syncedKey.Store(&commitment)
		}
		return err
	})
	if err == nil && !created {
		key, err = readSharedTelemetryKey(t, b, root, path, lock)
		if errors.Is(err, os.ErrNotExist) {
			err = ErrTelemetryKey
		}
	}
	return key, err
}

func syncLoadedKey(t *TelemetryLogger, b *telemetryBudget, root string, key telemetryKey) error {
	commitment := key.commitment(root)
	if synced := t.syncedKey.Load(); synced == nil || *synced != commitment {
		// 前一个进程可能在 rename 后、目录 sync 前退出。
		if err := syncTelemetryKeyDir(root); err != nil {
			return err
		}
		t.syncedKey.Store(&commitment)
	}
	return b.check()
}
