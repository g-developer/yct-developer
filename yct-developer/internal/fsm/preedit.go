package fsm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
)

type preEditObservation struct {
	Turn        int                   `json:"turn"`
	ToolCallID  string                `json:"tool_call_id"`
	Observation BlobFingerprintResult `json:"observation"`
	Topology    *archgraph.StateScope `json:"topology,omitempty"`
}

func (c evidenceCoordinator) preEditDir(st *SessionStateV2) string {
	return filepath.Join(c.engine.opts.StateRoot, "fpcache", c.engine.repoRootHash, "preedit", BlobSHA256([]byte(st.ContextID)))
}

func (c evidenceCoordinator) capturePreEditObservation(st *SessionStateV2, env eventbus.EnvelopeV2, rel string, src []byte, topology *archgraph.StateScope) error {
	record := preEditObservation{Topology: topology, Turn: st.TurnIndex, Observation: ExtractFileSitesWithTxResolver(c.engine.opts.StateRoot, c.engine.repoRootHash, rel, src, newDiskTxResolver(c.engine.opts.RepoRoot, rel))}
	if env.ToolCallID != nil {
		record.ToolCallID = *env.ToolCallID
	}
	// 仅持久化解析结果，不落盘源码；每个上下文和文件只保留最近一次写前观测。
	dir := c.preEditDir(st)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".preedit-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, BlobSHA256([]byte(rel))+".json"))
}

func (c evidenceCoordinator) consumePreEditObservation(st *SessionStateV2, env eventbus.EnvelopeV2, rel string) (*preEditObservation, error) {
	path := filepath.Join(c.preEditDir(st), BlobSHA256([]byte(rel))+".json")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var record preEditObservation
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, fmt.Errorf("invalid pre-edit observation: %w", err)
	}
	callID := ""
	if env.ToolCallID != nil {
		callID = *env.ToolCallID
	}
	if record.Turn != st.TurnIndex || record.ToolCallID != callID {
		return nil, fmt.Errorf("pre-edit observation belongs to another turn or tool call")
	}
	if err := os.Remove(path); err != nil {
		return nil, err
	}
	return &record, nil
}
