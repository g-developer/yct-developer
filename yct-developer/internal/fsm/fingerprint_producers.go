package fsm

import "github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/fingerprints"

const (
	unboundedQueryFingerprint = fingerprints.UnboundedQueryFingerprint
	txBoundaryFingerprint     = fingerprints.TxBoundaryFingerprint
)

var wireFingerprintProducer = fingerprints.WireFingerprintProducer

// FingerprintProducerIDs enumerates the callbacks used by static extraction and S3 comparison.
func FingerprintProducerIDs() []string {
	extra := make([]string, 0, len(topologyProducers))
	for _, producer := range topologyProducers {
		extra = append(extra, producer.id)
	}
	return fingerprints.BaseFingerprintProducerIDs(extra...)
}

func addWireTransitionSites(rel string, next *BlobFingerprintResult, prev *BlobFingerprintResult, tracked *FileFingerprintStateV2) {
	fingerprints.AddWireTransitionSites(rel, next, prev, tracked)
}
