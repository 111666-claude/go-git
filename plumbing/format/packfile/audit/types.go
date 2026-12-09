package audit

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// SchemaVersion is the version of the report and checkpoint on-disk schema.
// It is bumped when the JSON shape changes incompatibly.
const SchemaVersion = 1

// DefaultBatchSize is the number of pack entries per committed batch when
// [WithBatchSize] is not supplied. Batches are the unit of persistence and
// resume: a batch is either fully committed or absent.
const DefaultBatchSize = 256

// DefaultMaxDeltaDepth is the policy bound on a delta chain's length. It
// matches the chain cap used by the go-git pack encoder
// (packfile.maxChainLength) and is comfortably above the chains Git itself
// produces by default. Chains longer than this are reported with
// [CodeChainTooDeep] and the offending objects are rejected.
const DefaultMaxDeltaDepth = 64

// DefaultCacheBytes bounds the in-memory cache of resolved delta bases.
// Resolved objects larger than the per-object threshold are spilled to the
// state directory instead of being retained in RAM.
const DefaultCacheBytes int64 = 32 << 20 // 32 MiB

// DefaultCacheEntries bounds the number of cached resolved bases.
const DefaultCacheEntries = 256

// LargeObjectThreshold is the resolved-object size above which a chain base
// is spilled to a temporary file rather than held as a byte slice.
const LargeObjectThreshold int64 = 4 << 20 // 4 MiB

// Severity classifies an [Issue].
type Severity string

const (
	// SeverityError marks a defect that makes an object or the pack itself
	// untrustworthy. Records carrying an error issue have [ObjectRecord.Status]
	// set to [StatusInvalid] and are rejected from the verified set.
	SeverityError Severity = "error"
	// SeverityWarning marks an anomaly that does not by itself invalidate an
	// object (for example a duplicate index entry whose IDs still agree).
	SeverityWarning Severity = "warning"
)

// Stable machine-readable issue codes. The codes are part of the report
// contract: consumers should switch on them rather than on human messages.
const (
	// Pack-level structural and checksum defects.
	CodePackSignature  = "pack_signature_invalid"
	CodePackVersion    = "pack_version_unsupported"
	CodePackTooShort   = "pack_truncated"
	CodePackChecksum   = "pack_checksum_mismatch"
	CodeIndexChecksum  = "index_checksum_mismatch"
	CodeIndexCount     = "index_count_mismatch"
	CodeIndexMalformed = "index_malformed"
	CodeIndexPackCheck = "index_pack_checksum_mismatch"
	CodeLooseObject    = "loose_object_invalid"

	// Per-entry structural defects.
	CodeHeaderInvalid   = "object_header_invalid"
	CodeObjectTruncated = "object_truncated"
	CodeInflate         = "object_inflate_failed"
	CodeSizeMismatch    = "object_size_mismatch"
	CodeCRCMismatch     = "object_crc_mismatch"
	CodeOIDMismatch     = "object_id_mismatch"

	// Delta chain defects.
	CodeBaseOffset   = "delta_base_offset_invalid"
	CodeBaseMissing  = "delta_base_missing"
	CodeBaseExternal = "delta_base_external"
	CodeChainCycle   = "delta_chain_cycle"
	CodeChainTooDeep = "delta_chain_too_deep"
	CodeDeltaInvalid = "delta_invalid"

	// Identity / store-wide defects.
	CodeDuplicateObject = "duplicate_object"

	// Checkpoint / resume defects.
	CodeCheckpointMismatch = "checkpoint_mismatch"
)

// Record status values.
const (
	// StatusOK means every applicable check for the record passed.
	StatusOK = "ok"
	// StatusInvalid means at least one error-severity issue was attached and
	// the object must be rejected by callers.
	StatusInvalid = "invalid"
)

// Run status values stored in the checkpoint.
const (
	RunRunning   = "running"
	RunCompleted = "completed"
	RunCanceled  = "canceled"
	RunFailed    = "failed"
)

// Sentinel errors returned by the audit entry points. Object-level corruption
// is never returned as a Go error: it is reported as [Issue] values. These
// sentinels describe failures of the audit process itself.
var (
	// ErrCheckpointNotFound is returned by [Resume] when the state directory
	// contains no checkpoint.
	ErrCheckpointNotFound = errors.New("audit: checkpoint not found")
	// ErrCheckpointMismatch is returned when an existing checkpoint was
	// created for a different target or configuration.
	ErrCheckpointMismatch = errors.New("audit: checkpoint does not match the audit target")
	// ErrPackNotFound is returned when the pack path does not exist.
	ErrPackNotFound = errors.New("audit: pack file not found")
	// ErrInvalidOption is returned when an option value is out of range.
	ErrInvalidOption = errors.New("audit: invalid option")
)

// Issue is one stable, located finding. Every location is expressed in pack
// coordinates: Offset is the byte offset of the relevant entry header or
// trailer in the pack file; Ordinal is the zero-based entry position in
// offset order (the same order `git verify-pack -v` prints).
type Issue struct {
	// Code is the stable machine-readable code (see Code* constants).
	Code string `json:"code"`
	// Severity is [SeverityError] or [SeverityWarning].
	Severity Severity `json:"severity"`
	// Message is a human-readable, self-contained description.
	Message string `json:"message"`
	// Offset is the pack byte offset associated with the finding, or -1 when
	// the finding has no pack location (for example an index-only defect).
	Offset int64 `json:"offset,omitempty"`
	// Ordinal is the pack entry ordinal associated with the finding, if any.
	Ordinal int `json:"ordinal,omitempty"`
	// OID is the recomputed or claimed object ID involved, when known.
	OID string `json:"oid,omitempty"`
	// ExpectedOID is the ID claimed by the index, when relevant.
	ExpectedOID string `json:"expected_oid,omitempty"`
	// BaseOID is the immediate delta base ID, when relevant.
	BaseOID string `json:"base_oid,omitempty"`
	// ChainDepth is the chain depth observed at the finding.
	ChainDepth int `json:"chain_depth,omitempty"`
	// Path is the file path the finding refers to (pack, idx or loose object).
	Path string `json:"path,omitempty"`
}

// ChainStep is one link of a resolved delta chain, from the audited object
// toward its non-delta root.
type ChainStep struct {
	// Ordinal is the link's entry ordinal in offset order.
	Ordinal int `json:"ordinal"`
	// Offset is the link entry's pack offset.
	Offset int64 `json:"offset"`
	// DiskType is the pack header type of the link (ofs-delta/ref-delta or
	// the canonical type of the root).
	DiskType string `json:"disk_type"`
	// OID is the canonical object ID of the link when it could be resolved.
	OID string `json:"oid,omitempty"`
}

// ObjectRecord is the complete audit result for one pack entry. Records are
// serialized as one JSON object per line in the batch JSONL files. The shape
// is deterministic: no timestamps, random identifiers or maps with
// nondeterministic iteration appear in a record.
type ObjectRecord struct {
	// Ordinal is the zero-based entry position in pack offset order.
	Ordinal int `json:"ordinal"`
	// Batch is the zero-based batch index that produced the record.
	Batch int `json:"batch"`
	// Offset is the entry header's byte offset in the pack.
	Offset int64 `json:"offset"`
	// ContentOffset is the offset of the entry's compressed payload.
	ContentOffset int64 `json:"content_offset"`
	// CompressedSize is the raw entry span in bytes (header, base reference
	// and compressed payload), matching the size column printed by
	// `git verify-pack -v`.
	CompressedSize int64 `json:"compressed_size"`

	// DiskType is the type encoded in the pack entry header: one of
	// commit, tree, blob, tag, ofs-delta or ref-delta.
	DiskType string `json:"disk_type"`
	// Type is the canonical resolved object type (commit/tree/blob/tag).
	// For delta entries it is the root base's type once the chain resolves.
	Type string `json:"type,omitempty"`

	// DeclaredSize is the size encoded in the entry header. For a regular
	// object it is the uncompressed object content size; for a delta entry it
	// is the uncompressed delta instruction-stream size.
	DeclaredSize int64 `json:"declared_size"`
	// Size is the canonical resolved object content size. For delta entries
	// this is the target size after applying the chain.
	Size int64 `json:"size"`

	// CRC32 is the CRC-32 of the raw entry bytes [Offset, Offset+
	// CompressedSize), as Git's idx v2 stores it.
	CRC32 uint32 `json:"crc32"`
	// ExpectedCRC32 is the CRC-32 recorded in the idx, when an index is used.
	ExpectedCRC32 uint32 `json:"expected_crc32,omitempty"`
	// CRCMatch reports whether CRC32 equals ExpectedCRC32. When no index is
	// present it is true and ExpectedCRC32 is zero.
	CRCMatch bool `json:"crc_match"`

	// OID is the recomputed canonical object ID (hex). For delta entries the
	// full chain is applied before hashing, exactly as Git does when indexing.
	OID string `json:"oid,omitempty"`
	// ExpectedOID is the ID recorded by the idx at this offset, when present.
	ExpectedOID string `json:"expected_oid,omitempty"`
	// OIDMatch compares OID with ExpectedOID. It is nil when no index ID is
	// available or the object could not be resolved.
	OIDMatch *bool `json:"oid_match,omitempty"`

	// BaseOffset is the immediate delta base offset for OFS deltas.
	BaseOffset int64 `json:"base_offset,omitempty"`
	// BaseOID is the immediate delta base's canonical ID when known,
	// matching the base SHA column of `git verify-pack -v`.
	BaseOID string `json:"base_oid,omitempty"`
	// ChainDepth is the number of delta edges from this entry to its
	// non-delta root; 0 for non-delta entries.
	ChainDepth int `json:"chain_depth"`
	// Chain is the bounded chain walk (record first, root last). It is
	// populated for delta records.
	Chain []ChainStep `json:"chain,omitempty"`

	// Status is [StatusOK] or [StatusInvalid].
	Status string `json:"status"`
	// Issues are all findings attached to this entry.
	Issues []Issue `json:"issues,omitempty"`
}

// BatchMeta describes one committed batch file.
type BatchMeta struct {
	// Index is the zero-based batch index.
	Index int `json:"index"`
	// StartOrdinal is the first ordinal in the batch (inclusive).
	StartOrdinal int `json:"start_ordinal"`
	// EndOrdinal is the first ordinal after the batch (exclusive).
	EndOrdinal int `json:"end_ordinal"`
	// Count is the number of records in the batch.
	Count int `json:"count"`
	// File is the batch JSONL path relative to the state directory.
	File string `json:"file"`
	// SHA256 is the hex SHA-256 of the batch file bytes.
	SHA256 string `json:"sha256"`
	// Bytes is the batch file size in bytes.
	Bytes int64 `json:"bytes"`
}

// ChecksumState records a verified hash trailer.
type ChecksumState struct {
	// Algorithm is "sha1" or "sha256".
	Algorithm string `json:"algorithm"`
	// Actual is the checksum computed over the pack bytes.
	Actual string `json:"actual"`
	// Expected is the checksum stored in the pack trailer (and/or idx).
	Expected string `json:"expected"`
	// OK reports whether they match.
	OK bool `json:"ok"`
	// Offset is the trailer's offset in the pack file.
	Offset int64 `json:"offset"`
}

// PackReport is the aggregate result for one pack (or one loose-object
// collection in repository mode). Per-object detail is in the batch files.
type PackReport struct {
	// Kind is "pack" for a packfile report.
	Kind string `json:"kind"`
	// Path is the audited pack path as supplied.
	Path string `json:"path"`
	// Size is the pack file size in bytes.
	Size int64 `json:"size"`
	// IndexPath is the idx path used, if any.
	IndexPath string `json:"index_path,omitempty"`
	// ObjectFormat is "sha1" or "sha256".
	ObjectFormat string `json:"object_format"`

	// HeaderCount is the object count declared in the 12-byte pack header.
	HeaderCount uint32 `json:"header_count"`
	// IndexCount is the number of idx entries, when an index was read.
	IndexCount int `json:"index_count,omitempty"`

	// ObjectCount is the number of entry records produced. It matches the
	// number of lines `git verify-pack -v` prints for the pack.
	ObjectCount int `json:"object_count"`
	// ValidCount is the number of records with StatusOK.
	ValidCount int `json:"valid_count"`
	// InvalidCount is the number of records rejected.
	InvalidCount int `json:"invalid_count"`
	// UniqueCount is the number of distinct verified object IDs.
	UniqueCount int `json:"unique_object_count"`

	// TypeCounts counts canonical resolved types (commit/tree/blob/tag),
	// exactly as the second column of `git verify-pack -v`.
	TypeCounts map[string]int `json:"type_counts"`
	// DiskTypeCounts counts the raw pack header types, including deltas.
	DiskTypeCounts map[string]int `json:"disk_type_counts"`
	// ChainDepthDistribution maps chain depth to the number of delta
	// objects at that depth, matching the "chain length = N: M objects"
	// summary of `git verify-pack -v`.
	ChainDepthDistribution map[int]int `json:"chain_depth_distribution"`
	// ChainDepthMax is the largest observed chain depth.
	ChainDepthMax int `json:"chain_depth_max"`
	// ContentSizeTotal is the sum of canonical resolved object sizes.
	ContentSizeTotal int64 `json:"content_size_total"`

	// PackChecksum is the whole-pack trailer verification result.
	PackChecksum *ChecksumState `json:"pack_checksum,omitempty"`
	// IndexChecksumOK reports idx trailer validation; nil when no idx.
	IndexChecksumOK *bool `json:"index_checksum_ok,omitempty"`

	// Batches are the committed batch descriptors in order.
	Batches []BatchMeta `json:"batches"`
	// Issues contains pack/index-level (non-entry) findings. Entry findings
	// are attached to their records in the batch JSONL files.
	Issues []Issue `json:"issues,omitempty"`
	// FirstIssue is the earliest located finding across pack-level issues and
	// all entry records (ordinal/offset order).
	FirstIssue *Issue `json:"first_issue,omitempty"`

	// ErrorCount and WarningCount aggregate every issue, including those
	// attached to records.
	ErrorCount   int `json:"error_count"`
	WarningCount int `json:"warning_count"`

	// Completed is false when the run was canceled before the final batch.
	Completed bool `json:"completed"`
	// Truncated is true when the pack ended before its declared structure.
	Truncated bool `json:"truncated,omitempty"`
}

// LooseReport summarizes audited loose objects under objects/xx/yyy...
type LooseReport struct {
	Root         string         `json:"root"`
	ObjectCount  int            `json:"object_count"`
	ValidCount   int            `json:"valid_count"`
	InvalidCount int            `json:"invalid_count"`
	TypeCounts   map[string]int `json:"type_counts"`
	Batches      []BatchMeta    `json:"batches"`
	Issues       []Issue        `json:"issues,omitempty"`
	FirstIssue   *Issue         `json:"first_issue,omitempty"`
	ErrorCount   int            `json:"error_count"`
	WarningCount int            `json:"warning_count"`
	Completed    bool           `json:"completed"`
}

// Summary is the cross-target aggregate of a [Report].
type Summary struct {
	PackCount     int   `json:"pack_count"`
	LooseCount    int   `json:"loose_object_count"`
	ObjectCount   int   `json:"object_count"`
	ValidCount    int   `json:"valid_count"`
	InvalidCount  int   `json:"invalid_count"`
	UniqueCount   int   `json:"unique_object_count"`
	ErrorCount    int   `json:"error_count"`
	WarningCount  int   `json:"warning_count"`
	ChainDepthMax int   `json:"chain_depth_max"`
	BytesAudited  int64 `json:"bytes_audited"`
	DurationMS    int64 `json:"duration_ms"`
}

// Report is the complete audit result. For a single pack, [Report.Pack] is
// set and [Report.Kind] is "pack". For a repository, [Report.Packs] and
// optionally [Report.Loose] are set and Kind is "repository".
type Report struct {
	SchemaVersion int       `json:"schema_version"`
	Kind          string    `json:"kind"`
	CreatedAt     time.Time `json:"created_at"`
	// Target is the pack path or repository directory that was audited.
	Target string `json:"target"`
	// StateDir is the checkpoint/batch directory used by the run.
	StateDir string `json:"state_dir,omitempty"`

	Completed bool `json:"completed"`
	Canceled  bool `json:"canceled"`
	// Resumed is true when the run continued from an existing checkpoint.
	Resumed bool `json:"resumed"`

	Pack    *PackReport   `json:"pack,omitempty"`
	Packs   []*PackReport `json:"packs,omitempty"`
	Loose   *LooseReport  `json:"loose,omitempty"`
	Summary Summary       `json:"summary"`

	// Issues are process/target-level findings not tied to one pack.
	Issues []Issue `json:"issues,omitempty"`
	// FirstError is the earliest located error across all targets.
	FirstError *Issue `json:"first_error,omitempty"`
}

// OK reports whether the audit completed and no error-severity finding was
// recorded. A canceled run is never OK even if all committed batches are
// clean.
func (r *Report) OK() bool {
	return r != nil && r.Completed && !r.Canceled && r.Summary.ErrorCount == 0
}

// HasErrors reports whether any error-severity finding was recorded.
func (r *Report) HasErrors() bool {
	return r != nil && r.Summary.ErrorCount > 0
}

// Batch is one committed batch delivered to a [BatchHandler].
type Batch struct {
	// Meta is the persisted batch descriptor.
	Meta BatchMeta
	// Records are the batch records in ordinal order.
	Records []*ObjectRecord
}

// BatchHandler is invoked after a batch has been durably committed. If it
// returns an error, the run stops and that error is returned to the caller;
// the committed batch remains on disk. A handler may cancel the run's
// context to exercise cancellation between batches.
type BatchHandler func(Batch) error

// Config configures an audit run. Use the With* options.
type Config struct {
	batchSize     int
	stateDir      string
	indexPath     string
	maxDeltaDepth int
	cacheBytes    int64
	cacheEntries  int
	objectFormat  string
	handler       BatchHandler
	now           func() time.Time
}

// Option configures [Pack], [Resume] or [Repository].
type Option func(*Config) error

// WithBatchSize sets the number of entries per batch. Values below 1 are
// rejected. The default is [DefaultBatchSize].
func WithBatchSize(n int) Option {
	return func(c *Config) error {
		if n < 1 {
			return fmt.Errorf("%w: batch size must be >= 1, got %d", ErrInvalidOption, n)
		}
		c.batchSize = n
		return nil
	}
}

// WithStateDir sets the directory holding state.json and the batch files.
// The directory and its batches subdirectory are created. If it already
// contains a matching checkpoint, the run resumes from it. When unset, a
// fresh temporary directory is created and its path is available as
// [Report.StateDir].
func WithStateDir(dir string) Option {
	return func(c *Config) error {
		if dir == "" {
			return fmt.Errorf("%w: state directory is empty", ErrInvalidOption)
		}
		c.stateDir = dir
		return nil
	}
}

// WithIndexPath forces the idx file to use instead of the automatic
// `<pack>.idx` discovery.
func WithIndexPath(path string) Option {
	return func(c *Config) error {
		if path == "" {
			return fmt.Errorf("%w: index path is empty", ErrInvalidOption)
		}
		c.indexPath = path
		return nil
	}
}

// WithMaxDeltaDepth sets the chain-depth policy bound. Chains longer than n
// produce [CodeChainTooDeep]. The default is [DefaultMaxDeltaDepth].
func WithMaxDeltaDepth(n int) Option {
	return func(c *Config) error {
		if n < 1 {
			return fmt.Errorf("%w: max delta depth must be >= 1, got %d", ErrInvalidOption, n)
		}
		c.maxDeltaDepth = n
		return nil
	}
}

// WithContentCacheBytes bounds the memory used by cached resolved delta
// bases. The default is [DefaultCacheBytes]. Objects larger than
// [LargeObjectThreshold] spill to disk regardless.
func WithContentCacheBytes(n int64) Option {
	return func(c *Config) error {
		if n < 0 {
			return fmt.Errorf("%w: cache bytes must be >= 0", ErrInvalidOption)
		}
		c.cacheBytes = n
		return nil
	}
}

// WithBatchHandler registers a callback invoked after each batch is committed.
func WithBatchHandler(h BatchHandler) Option {
	return func(c *Config) error {
		c.handler = h
		return nil
	}
}

// WithObjectFormat forces the object hash format ("sha1" or "sha256"). By
// default the format is detected from the idx/pack trailer.
func WithObjectFormat(format string) Option {
	return func(c *Config) error {
		switch format {
		case "sha1", "sha256":
			c.objectFormat = format
		default:
			return fmt.Errorf("%w: unsupported object format %q", ErrInvalidOption, format)
		}
		c.objectFormat = format
		return nil
	}
}

// withDefaults fills unset Config fields.
func (c *Config) withDefaults() {
	if c.batchSize == 0 {
		c.batchSize = DefaultBatchSize
	}
	if c.maxDeltaDepth == 0 {
		c.maxDeltaDepth = DefaultMaxDeltaDepth
	}
	if c.cacheBytes == 0 {
		c.cacheBytes = DefaultCacheBytes
	}
	if c.cacheEntries == 0 {
		c.cacheEntries = DefaultCacheEntries
	}
	if c.now == nil {
		c.now = time.Now
	}
}

// ctxDone reports whether ctx has been canceled.
func ctxDone(ctx context.Context) bool {
	return ctx != nil && ctx.Err() != nil
}
