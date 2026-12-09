package audit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	stateFileName  = "state.json"
	reportFileName = "report.json"
	batchesDirName = "batches"
	batchFileFmt   = "batch-%06d.jsonl"
	tmpSuffix      = ".tmp"
)

// TargetFingerprint identifies the audited target so a checkpoint cannot be
// silently resumed against a different file or a changed pack size.
type TargetFingerprint struct {
	// Kind is "pack" (repository checkpoints embed per-pack state).
	Kind string `json:"kind"`
	// Path is the absolute target path.
	Path string `json:"path"`
	// Size is the target file size in bytes at checkpoint creation.
	Size int64 `json:"size"`
}

// Checkpoint is the durable resumption state persisted as state.json.
type Checkpoint struct {
	Version int    `json:"version"`
	RunID   string `json:"run_id"`
	Kind    string `json:"kind"`

	Target        TargetFingerprint `json:"target"`
	ObjectFormat  string            `json:"object_format"`
	BatchSize     int               `json:"batch_size"`
	MaxDeltaDepth int               `json:"max_delta_depth"`
	IndexPath     string            `json:"index_path,omitempty"`

	// HeaderCount is the count declared by the pack header.
	HeaderCount uint32 `json:"header_count"`
	// IndexCount is the number of entries in the idx used, when any.
	IndexCount int `json:"index_count,omitempty"`
	// TotalOrdinals is the number of records the run expects to produce.
	TotalOrdinals int `json:"total_ordinals"`
	// NextOrdinal is the first ordinal not yet committed.
	NextOrdinal int `json:"next_ordinal"`
	// NextOffset is the sequential-scan resume position (no idx mode).
	NextOffset int64 `json:"next_offset,omitempty"`
	// Truncated records that the pack ended before its declared structure.
	Truncated bool `json:"truncated,omitempty"`

	Status  string `json:"status"`
	Resumed bool   `json:"resumed"`
	Error   string `json:"error,omitempty"`

	Batches []BatchMeta `json:"batches"`
	// Issues are run/pack-level findings (checksum, index, header); entry
	// findings live in the batch records.
	Issues []Issue `json:"issues,omitempty"`

	PackChecksum    *ChecksumState `json:"pack_checksum,omitempty"`
	IndexChecksumOK *bool          `json:"index_checksum_ok,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// batchStore owns a state directory's checkpoint and batch files.
type batchStore struct {
	dir        string
	batchesDir string
}

func newBatchStore(dir string) (*batchStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: empty state directory", ErrInvalidOption)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	bs := &batchStore{
		dir:        abs,
		batchesDir: filepath.Join(abs, batchesDirName),
	}
	if err := os.MkdirAll(bs.batchesDir, 0o755); err != nil {
		return nil, fmt.Errorf("create state directory %q: %w", abs, err)
	}
	return bs, nil
}

func (s *batchStore) statePath() string  { return filepath.Join(s.dir, stateFileName) }
func (s *batchStore) reportPath() string { return filepath.Join(s.dir, reportFileName) }
func (s *batchStore) batchPath(meta BatchMeta) string {
	return filepath.Join(s.dir, meta.File)
}

// newRunID returns an opaque, ordering-independent run identifier.
func newRunID(now time.Time) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand failure is environment-breaking; fall back to time alone.
		return fmt.Sprintf("run-%d", now.UnixNano())
	}
	return fmt.Sprintf("run-%d-%s", now.UnixNano(), hex.EncodeToString(b[:]))
}

// newCheckpoint initializes a checkpoint for a fresh run.
func newCheckpoint(target TargetFingerprint, cfg *Config, headerCount uint32, total int, now time.Time) *Checkpoint {
	return &Checkpoint{
		Version:       SchemaVersion,
		RunID:         newRunID(now),
		Kind:          "pack",
		Target:        target,
		ObjectFormat:  cfg.objectFormat,
		BatchSize:     cfg.batchSize,
		MaxDeltaDepth: cfg.maxDeltaDepth,
		HeaderCount:   headerCount,
		TotalOrdinals: total,
		Status:        RunRunning,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
}

// loadCheckpoint reads and validates the checkpoint. A missing state file
// returns ErrCheckpointNotFound (wrapped).
func loadCheckpoint(dir string) (*Checkpoint, error) {
	data, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrCheckpointNotFound, dir)
		}
		return nil, err
	}
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil, fmt.Errorf("parse checkpoint %q: %w", filepath.Join(dir, stateFileName), err)
	}
	if cp.Version != SchemaVersion {
		return nil, fmt.Errorf("%w: schema version %d is not supported", ErrCheckpointMismatch, cp.Version)
	}
	return &cp, nil
}

// saveCheckpoint atomically writes the checkpoint and fsyncs it.
func (s *batchStore) saveCheckpoint(cp *Checkpoint) error {
	cp.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, stateFileName+".*"+tmpSuffix)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, s.statePath()); err != nil {
		cleanup()
		return err
	}
	syncDir(s.dir)
	return nil
}

// writeBatch serializes records as JSONL to the batch file for index and
// returns its descriptor. The file is written via a temp name, fsynced and
// atomically renamed, so a crash or cancellation never leaves a partial
// batch under its final name.
func (s *batchStore) writeBatch(index, start, end int, records []*ObjectRecord) (BatchMeta, error) {
	name := fmt.Sprintf(batchFileFmt, index)
	rel := filepath.Join(batchesDirName, name)
	final := filepath.Join(s.batchesDir, name)

	tmp, err := os.CreateTemp(s.batchesDir, name+"."+"*"+tmpSuffix)
	if err != nil {
		return BatchMeta{}, err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	h := sha256.New()
	w := io.MultiWriter(tmp, h)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, rec := range records {
		if rec == nil {
			continue
		}
		if err := enc.Encode(rec); err != nil {
			_ = tmp.Close()
			cleanup()
			return BatchMeta{}, err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return BatchMeta{}, err
	}
	fi, err := tmp.Stat()
	if err != nil {
		_ = tmp.Close()
		cleanup()
		return BatchMeta{}, err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return BatchMeta{}, err
	}
	if err := os.Rename(tmpName, final); err != nil {
		cleanup()
		return BatchMeta{}, err
	}
	syncDir(s.batchesDir)

	return BatchMeta{
		Index:        index,
		StartOrdinal: start,
		EndOrdinal:   end,
		Count:        len(records),
		File:         rel,
		SHA256:       hex.EncodeToString(h.Sum(nil)),
		Bytes:        fi.Size(),
	}, nil
}

// verifyBatch re-hashes a committed batch file and checks its size.
func (s *batchStore) verifyBatch(meta BatchMeta) error {
	f, err := os.Open(s.batchPath(meta))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != meta.Bytes {
		return fmt.Errorf("batch %d: size changed: %d != %d", meta.Index, n, meta.Bytes)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != meta.SHA256 {
		return fmt.Errorf("batch %d: sha256 mismatch: %s != %s", meta.Index, got, meta.SHA256)
	}
	return nil
}

// readRecords streams a batch file's records.
func (s *batchStore) readRecords(meta BatchMeta, fn func(*ObjectRecord) error) error {
	f, err := os.Open(s.batchPath(meta))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(f)
	for {
		var rec ObjectRecord
		if err := dec.Decode(&rec); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("decode %s: %w", meta.File, err)
		}
		if err := fn(&rec); err != nil {
			return err
		}
	}
}

// writeReport atomically writes the final aggregate report as indented JSON.
func (s *batchStore) writeReport(report *Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, reportFileName+".*"+tmpSuffix)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, s.reportPath()); err != nil {
		cleanup()
		return err
	}
	syncDir(s.dir)
	return nil
}

// syncDir fsyncs a directory so renames inside it are durable. On platforms
// where opening a directory for sync is unsupported it is a no-op.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer func() { _ = d.Close() }()
	_ = d.Sync()
}

// sortedBatches returns checkpoint batches ordered by index.
func sortedBatches(cp *Checkpoint) []BatchMeta {
	out := make([]BatchMeta, len(cp.Batches))
	copy(out, cp.Batches)
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}
