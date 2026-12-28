package eventbus

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	agyExitCodeRe  = regexp.MustCompile(`(?m)^(?:Duration:[^\n]*\n)?Command exited with code (\d+)\.?`)
	agyOutputPtrRe = regexp.MustCompile(`file://([^\s"'<>]+/steps/\d+/output\.txt)`)
)

// TranscriptCorrelationResult captures bounded AGY transcript correlation outcome.
type TranscriptCorrelationResult struct {
	Found         bool
	HasExitCode   bool
	ExitCode      int
	ExitSource    string
	Excerpt       string
	AbstainReason string
}

// AGYTranscriptWindowBytes is the RFC §4.4.2 bounded 256 KB tail scan window.
const AGYTranscriptWindowBytes = 256 * 1024

// CorrelateAGYTranscriptByStepIdx reverse-scans at most 256 KB from the end of transcriptPath.
func CorrelateAGYTranscriptByStepIdx(transcriptPath string, stepIdx int) TranscriptCorrelationResult {
	res := scanTranscriptFileTail(transcriptPath, stepIdx, true)
	if res.AbstainReason == "truncated_compact_content" {
		fullPath := filepath.Join(filepath.Dir(transcriptPath), "transcript_full.jsonl")
		if fullPath != transcriptPath {
			if _, err := os.Stat(fullPath); err == nil {
				return scanTranscriptFileTail(fullPath, stepIdx, false)
			}
		}
		res.ExitSource = ExitSourceUncorrelatedAbstain
	}
	return res
}

type agyTranscriptLine struct {
	StepIndex       *int     `json:"step_index"`
	ExitCode        *int     `json:"exit_code"`
	HasExitCodeKey  bool     `json:"-"`
	Content         string   `json:"content"`
	Output          string   `json:"output"`
	Result          string   `json:"result"`
	TruncatedFields []string `json:"truncated_fields"`
	Status          string   `json:"status"`
}

func scanTranscriptFileTail(path string, stepIdx int, allowFullFallback bool) TranscriptCorrelationResult {
	buf, abstain := readTranscriptTailWindow(path)
	if abstain != "" {
		return TranscriptCorrelationResult{ExitSource: ExitSourceUncorrelatedAbstain, AbstainReason: abstain}
	}
	lines := bytes.Split(buf, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		rawLine := bytes.TrimSpace(lines[i])
		if len(rawLine) == 0 {
			continue
		}
		if res, matched := evaluateTranscriptRecord(rawLine, stepIdx, allowFullFallback); matched {
			return res
		}
	}
	return TranscriptCorrelationResult{
		ExitSource:    ExitSourceUncorrelatedAbstain,
		AbstainReason: "step_idx_not_in_256kb_window",
	}
}

func readTranscriptTailWindow(path string) ([]byte, string) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "transcript_unreadable"
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, "transcript_stat_failed"
	}
	size := info.Size()
	if size == 0 {
		return nil, "transcript_empty"
	}
	readSize := int64(AGYTranscriptWindowBytes)
	truncatedHead := false
	startOffset := int64(0)
	if size > readSize {
		startOffset = size - readSize
		truncatedHead = true
	} else {
		readSize = size
	}
	if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
		return nil, "transcript_seek_failed"
	}
	buf := make([]byte, readSize)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, "transcript_read_failed"
	}
	buf = buf[:n]
	if truncatedHead {
		nl := bytes.IndexByte(buf, '\n')
		if nl < 0 {
			return nil, "oversize_line_exceeds_256kb_window"
		}
		buf = buf[nl+1:]
	}
	return buf, ""
}

func evaluateTranscriptRecord(rawLine []byte, stepIdx int, allowFullFallback bool) (TranscriptCorrelationResult, bool) {
	var rec agyTranscriptLine
	if err := json.Unmarshal(rawLine, &rec); err != nil || rec.StepIndex == nil || *rec.StepIndex != stepIdx {
		return TranscriptCorrelationResult{}, false
	}
	if allowFullFallback && slices.Contains(rec.TruncatedFields, "content") {
		return TranscriptCorrelationResult{
			Found:         true,
			ExitSource:    ExitSourceUncorrelatedAbstain,
			AbstainReason: "truncated_compact_content",
		}, true
	}

	var rawMap map[string]any
	if err := json.Unmarshal(rawLine, &rawMap); err != nil {
		return TranscriptCorrelationResult{
			Found:         true,
			ExitSource:    ExitSourceUncorrelatedAbstain,
			AbstainReason: "malformed_transcript_json",
		}, true
	}
	return resolveTranscriptOutcome(rec, rawMap), true
}

func resolveTranscriptOutcome(rec agyTranscriptLine, rawMap map[string]any) TranscriptCorrelationResult {
	body := firstNonEmptyEventStr(rec.Content, rec.Output, rec.Result)
	if rec.ExitCode != nil {
		_, _, excerpt := ParseAGYCommandResult(body)
		return TranscriptCorrelationResult{
			Found: true, HasExitCode: true, ExitCode: *rec.ExitCode,
			ExitSource: ExitSourceStructuredExitCode, Excerpt: excerpt,
		}
	}
	rawExit, hasExitKey := rawMap["exit_code"]
	if (hasExitKey && rawExit == nil) || isPendingTranscriptStatus(rec.Status) {
		return TranscriptCorrelationResult{
			Found: true, ExitSource: ExitSourceUnobservableBackground, AbstainReason: "background_command_pending",
		}
	}
	if code, ok, excerpt := ParseAGYCommandResult(body); ok {
		return TranscriptCorrelationResult{
			Found: true, HasExitCode: true, ExitCode: code,
			ExitSource: ExitSourceProseExitLine, Excerpt: excerpt,
		}
	}
	return TranscriptCorrelationResult{
		Found: true, ExitSource: ExitSourceUncorrelatedAbstain, AbstainReason: "step_found_without_exit_code",
	}
}

func isPendingTranscriptStatus(status string) bool {
	return strings.EqualFold(status, "background") || strings.EqualFold(status, "running")
}

func firstNonEmptyEventStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func readFileTailBounded(path string, maxBytes int64) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return "", false
	}
	size := info.Size()
	if size == 0 {
		return "", true
	}
	offset := int64(0)
	toRead := size
	if size > maxBytes {
		offset = size - maxBytes
		toRead = maxBytes
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", false
	}
	buf := make([]byte, toRead)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", false
	}
	return string(buf[:n]), true
}
