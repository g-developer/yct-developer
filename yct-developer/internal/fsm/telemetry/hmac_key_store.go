package telemetry

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

// updateTelemetryKey runs with the exclusive key lock and returns whether it published a key.
func updateTelemetryKey(b *telemetryBudget, root, path string, rotate bool) (telemetryKey, bool, error) {
	key, shouldCreate, err := prepareTelemetryKeyUpdate(path, rotate)
	if err != nil || !shouldCreate {
		return key, false, err
	}
	key.secret = make([]byte, 32)
	if _, err := rand.Read(key.secret); err != nil {
		return key, false, ErrTelemetryKeyIO
	}
	key.KeyB64 = base64.StdEncoding.EncodeToString(key.secret)
	key.CreatedAt = time.Now().UTC()
	if err := writeTelemetryKey(b, root, path, key.telemetryKeyFile); err != nil {
		return key, false, err
	}
	return key, true, syncTelemetryKeyDir(root)
}

func prepareTelemetryKeyUpdate(path string, rotate bool) (telemetryKey, bool, error) {
	var key telemetryKey
	_, err := os.Lstat(path)
	if err == nil {
		if !rotate {
			return key, false, nil
		}
		key, err = readTelemetryKey(path)
		if err != nil {
			return key, false, err
		}
		if key.Gen == ^uint64(0) {
			return key, false, ErrTelemetryKey
		}
		key.Gen++
		return key, true, nil
	}
	if !os.IsNotExist(err) {
		return key, false, ErrTelemetryKeyIO
	}
	if rotate {
		return key, false, ErrTelemetryKey
	}
	key, err = generateInitialTelemetryKey()
	return key, err == nil, err
}

func generateInitialTelemetryKey() (telemetryKey, error) {
	var local [16]byte
	if _, err := rand.Read(local[:]); err != nil {
		return telemetryKey{}, ErrTelemetryKeyIO
	}
	local[6] = local[6]&0x0f | 0x40
	local[8] = local[8]&0x3f | 0x80
	return telemetryKey{
		telemetryKeyFile: telemetryKeyFile{
			Gen:            1,
			MachineScopeID: fmt.Sprintf("%x-%x-%x-%x-%x", local[:4], local[4:6], local[6:8], local[8:10], local[10:]),
		},
		localScope: hex.EncodeToString(local[:]),
	}, nil
}

func syncTelemetryKeyDir(root string) error {
	dir, err := os.Open(root)
	if err != nil {
		return ErrTelemetryKeyIO
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil || closeErr != nil {
		return ErrTelemetryKeyIO
	}
	return nil
}

func prepareTelemetryDir(path string, accessErr error) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return accessErr
	}
	info, err := os.Lstat(path)
	if err != nil {
		return accessErr
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm()&0o022 != 0 || !ok || int(stat.Uid) != os.Geteuid() {
		return ErrTelemetryPermission
	}
	return nil
}

func readTelemetryKey(path string) (telemetryKey, error) {
	f, err := openPrivateTelemetryFile(path, os.O_RDONLY, ErrTelemetryKeyIO)
	if err != nil {
		return telemetryKey{}, err
	}
	defer f.Close()
	const maxKeyBytes = 512
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyBytes+1))
	if err != nil {
		return telemetryKey{}, ErrTelemetryKeyIO
	}
	if len(raw) > maxKeyBytes {
		return telemetryKey{}, ErrTelemetryKey
	}
	return parseAndValidateTelemetryKey(raw)
}

func parseAndValidateTelemetryKey(raw []byte) (telemetryKey, error) {
	var key telemetryKey
	if StrictJSONDecode(raw, &key.telemetryKeyFile) != nil || key.Gen == 0 || key.CreatedAt.IsZero() {
		return telemetryKey{}, ErrTelemetryKey
	}
	var err error
	key.secret, err = base64.StdEncoding.Strict().DecodeString(key.KeyB64)
	if err != nil || len(key.secret) != 32 || base64.StdEncoding.EncodeToString(key.secret) != key.KeyB64 {
		return telemetryKey{}, ErrTelemetryKey
	}
	key.localScope = telemetryUUIDScope(key.MachineScopeID)
	if key.localScope == "" {
		return telemetryKey{}, ErrTelemetryKey
	}
	if !hasExactTelemetryKeyFields(raw) {
		return telemetryKey{}, ErrTelemetryKey
	}
	return key, nil
}

func hasExactTelemetryKeyFields(raw []byte) bool {
	// encoding/json 接受重复字段和大小写别名。磁盘格式只接受规范字段。
	fields := map[string]struct{}{"key_gen": {}, "key_b64": {}, "created_at": {}, "machine_scope_id": {}}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return false
	}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		name, ok := token.(string)
		if _, expected := fields[name]; !ok || !expected {
			return false
		}
		delete(fields, name)
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return false
		}
	}
	return len(fields) == 0
}

func telemetryUUIDScope(id string) string {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return ""
	}
	scope := strings.ToLower(strings.ReplaceAll(id, "-", ""))
	if len(scope) != 32 {
		return ""
	}
	decoded, err := hex.DecodeString(scope)
	if err != nil || decoded[6]>>4 != 4 || decoded[8]&0xc0 != 0x80 {
		return ""
	}
	return scope
}

func writeTelemetryKey(b *telemetryBudget, root, path string, key telemetryKeyFile) error {
	data, err := json.Marshal(key)
	if err != nil {
		return ErrTelemetryKeyIO
	}
	if err := b.check(); err != nil {
		return err
	}
	tmpName, err := writeTempTelemetryKeyFile(root, data)
	if err != nil {
		return err
	}
	defer os.Remove(tmpName)
	if err := b.check(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return ErrTelemetryKeyIO
	}
	return nil
}

func writeTempTelemetryKeyFile(root string, data []byte) (string, error) {
	temp, err := os.CreateTemp(root, ".telemetry_hmac_key-*")
	if err != nil {
		return "", ErrTelemetryKeyIO
	}
	name := temp.Name()
	cleanup := func(outErr error) error {
		temp.Close()
		os.Remove(name)
		return outErr
	}
	if err := temp.Chmod(0o600); err != nil {
		return "", cleanup(ErrTelemetryKeyIO)
	}
	n, writeErr := temp.Write(data)
	if n != len(data) || writeErr != nil {
		if n > 0 || writeErr == nil || errors.Is(writeErr, io.ErrShortWrite) {
			return "", cleanup(ErrTelemetryShortWrite)
		}
		return "", cleanup(ErrTelemetryKeyIO)
	}
	syncErr := temp.Sync()
	closeErr := temp.Close()
	if syncErr != nil || closeErr != nil {
		os.Remove(name)
		return "", ErrTelemetryKeyIO
	}
	return name, nil
}

// StrictJSONDecode unmarshals JSON while rejecting unknown fields and trailing tokens.
func StrictJSONDecode(raw []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("unexpected data after JSON payload")
	}
	return nil
}
