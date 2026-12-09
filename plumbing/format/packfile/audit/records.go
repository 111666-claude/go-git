package audit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// sha256Key maps an unrecognized OID string into the fixed-size duplicate
// key space. Valid Git IDs are always hex of the configured size and use the
// direct copy in [oidKey]; this fallback only keeps malformed IDs from
// colliding on a truncated key.
func sha256Key(b []byte) [32]byte {
	return sha256.Sum256(b)
}

// IterateRecords streams every record in a state directory's committed
// batches in ordinal order. The callback may return an error to stop
// iteration; that error is returned unchanged.
//
// The checkpoint must exist (a run was started with [WithStateDir] pointing
// at dir). Batch files are verified by their recorded SHA-256 while
// iterating only when Verify is requested via [ReadRecords]'s helper; this
// iterator trusts the checkpoint descriptors.
func IterateRecords(stateDir string, fn func(*ObjectRecord) error) error {
	cp, err := loadCheckpoint(stateDir)
	if err != nil {
		return err
	}
	store, err := newBatchStore(stateDir)
	if err != nil {
		return err
	}
	for _, meta := range sortedBatches(cp) {
		if err := store.readRecords(meta, fn); err != nil {
			return err
		}
	}
	return nil
}

// ReadRecords loads all committed records into memory. For large packs prefer
// [IterateRecords] or a [BatchHandler] to keep the caller's memory bounded.
func ReadRecords(stateDir string) ([]*ObjectRecord, error) {
	var out []*ObjectRecord
	err := IterateRecords(stateDir, func(rec *ObjectRecord) error {
		out = append(out, rec)
		return nil
	})
	return out, err
}

// LoadReport reads the final report.json written by a completed run.
func LoadReport(stateDir string) (*Report, error) {
	data, err := os.ReadFile(filepath.Join(stateDir, reportFileName))
	if err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parse report: %w", err)
	}
	return &rep, nil
}
