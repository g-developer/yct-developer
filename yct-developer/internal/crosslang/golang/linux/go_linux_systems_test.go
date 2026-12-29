package linux_test

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"strings"
	"testing"
)

func TestP2LinuxKernelAndSystemsPhilosophyDetectors(t *testing.T) {
	// 1. Path-sensitive early-return mmap/FD leak without defer.
	earlyLeakSrc := []byte(`package sys
import "syscall"
func mapLeak(fd int, ok bool) error {
	data, err := syscall.Mmap(fd, 0, 4096, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return err
	}
	if !ok {
		return err
	}
	syscall.Munmap(data)
	return nil
}
`)
	// 2. RCU / CoW post-publish mutation after atomic Store.
	rcuSrc := []byte(`package sys
import "sync/atomic"
type Config struct { Rate int }
func publish(atomicPtr *atomic.Pointer[Config], rate int) {
	cfg := &Config{Rate: rate}
	atomicPtr.Store(cfg)
	cfg.Rate = rate + 1
}
`)
	// 3. Zero-copy subslice retained across Reset/Read iterations.
	zeroCopySrc := []byte(`package sys
import "io"
func readChunks(r io.Reader) [][]byte {
	buf := make([]byte, 64)
	var chunks [][]byte
	for {
		n, err := r.Read(buf)
		if err != nil { break }
		chunks = append(chunks, buf[:n])
	}
	return chunks
}
`)
	// 4. epoll EPOLLET without EAGAIN drain loop.
	epollSrc := []byte(`package sys
import "syscall"
func poll(epfd int, evs []syscall.EpollEvent, fd int, buf []byte) {
	_, _ = syscall.EpollWait(epfd, evs, -1)
	_, _ = syscall.Read(fd, buf)
}
`)
	// 5. Graceful drain ordering inversion (Close before Shutdown).
	drainSrc := []byte(`package sys
import (
	"context"
	"database/sql"
	"net/http"
)
func ShutdownServer(ctx context.Context, srv *http.Server, db *sql.DB) {
	_ = db.Close()
	_ = srv.Shutdown(ctx)
}
`)

	check := func(name string, src []byte, wantID, substr string) {
		t.Helper()
		sigs := crosslang.AnalyzeGoFile(name+".go", src)
		for _, s := range sigs {
			if s.SignalID == wantID && strings.Contains(s.Detail, substr) {
				if len(crosslang.ProjectHighOrderIssues([]crosslang.HighLevelSignal{s})) != 1 {
					t.Fatalf("%s did not project into HighOrderIssues: %+v", name, s)
				}
				return
			}
		}
		t.Fatalf("%s missing signal %s (%q): got %+v", name, wantID, substr, sigs)
	}

	check("early", earlyLeakSrc, crosslang.SigLinuxFDOrResourceLeak, "early returns")
	check("rcu", rcuSrc, crosslang.SigLinuxUnboundedMemoryOrIO, "RCU/CoW")
	check("zerocopy", zeroCopySrc, crosslang.SigLinuxUnboundedMemoryOrIO, "zero-copy subslice")
	check("epoll", epollSrc, crosslang.SigLinuxUnboundedPipeProcess, "EPOLLET")
	check("drain", drainSrc, crosslang.SigNetLBHealthcheckOrDrainRisk, "drain order inversion")
}
