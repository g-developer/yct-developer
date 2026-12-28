package fsm

import (
	"testing"
	"time"
)

func TestS3TimingBudgets(t *testing.T) {
	if s3TopologyPrepare != 350*time.Millisecond {
		t.Fatalf("s3TopologyPrepare = %v, want 350ms", s3TopologyPrepare)
	}
	if s3ViewRecheck != 50*time.Millisecond {
		t.Fatalf("s3ViewRecheck = %v, want 50ms", s3ViewRecheck)
	}
	if s3ViewRecheckLimit != 450*time.Millisecond {
		t.Fatalf("s3ViewRecheckLimit = %v, want 450ms", s3ViewRecheckLimit)
	}
}
