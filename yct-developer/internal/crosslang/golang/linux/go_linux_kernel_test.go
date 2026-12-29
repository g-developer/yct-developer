package linux_test

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"strings"
	"testing"
)

func TestGoLinuxKernelMmapAndFDLeak(t *testing.T) {
	badSrc := `package memmap

import "syscall"

func mapFile(fd int, length int) ([]byte, error) {
	data, err := syscall.Mmap(fd, 0, length, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	return data, nil
}
`
	signals, _, issues, gaps := crosslang.ObserveHighOrderFile(t.Context(), "", "internal/storage/mmap_bad.go", []byte(badSrc))
	if len(gaps) > 0 {
		t.Fatalf("ObserveHighOrderFile bad gaps: %+v", gaps)
	}
	var found bool
	for _, s := range signals {
		if s.SignalID == crosslang.SigLinuxFDOrResourceLeak && strings.Contains(s.Detail, "Munmap") {
			found = true
			if s.GoResource == nil || s.GoResource.CallKind != "mmap" {
				t.Fatalf("unexpected GoResource metadata: %+v", s.GoResource)
			}
		}
	}
	if !found || len(issues) == 0 {
		t.Fatalf("expected SigLinuxFDOrResourceLeak for Mmap without Munmap, got signals=%+v issues=%+v", signals, issues)
	}

	goodSrc := `package memmap

import "syscall"

func readMapped(fd int, length int) (byte, error) {
	data, err := syscall.Mmap(fd, 0, length, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return 0, err
	}
	defer syscall.Munmap(data)
	return data[0], nil
}
`
	goodSignals, _, _, goodGaps := crosslang.ObserveHighOrderFile(t.Context(), "", "internal/storage/mmap_good.go", []byte(goodSrc))
	if len(goodGaps) > 0 {
		t.Fatalf("ObserveHighOrderFile good gaps: %+v", goodGaps)
	}
	for _, s := range goodSignals {
		if s.SignalID == crosslang.SigLinuxFDOrResourceLeak {
			t.Fatalf("unexpected mmap leak warning when Munmap is deferred: %+v", goodSignals)
		}
	}
}
