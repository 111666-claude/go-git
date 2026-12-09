package audit

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-git/go-git/v6/plumbing"
	configfmt "github.com/go-git/go-git/v6/plumbing/format/config"
	githash "github.com/go-git/go-git/v6/plumbing/hash"
)

// Pack audits a single packfile (and its sibling idx when present).
//
// The run is split into batches of at most cfg.batchSize entries. Every
// committed batch is durably written under cfg.stateDir and the checkpoint is
// advanced. A canceled context or a process interruption leaves all committed
// batches intact; calling Pack again with the same [WithStateDir] (or
// [Resume]) continues at the first uncommitted ordinal.
//
// Object-level corruption is reported on the returned [Report] (and in the
// batch records), never as a Go error. The returned error is non-nil only for
// setup problems, checkpoint incompatibility, a batch handler failure or
// context cancellation.
func Pack(ctx context.Context, packPath string, opts ...Option) (*Report, error) {
	cfg := &Config{}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}
	cfg.withDefaults()
	return auditPackWithConfig(ctx, packPath, cfg)
}

// Resume continues a pack audit from the checkpoint in stateDir. Runtime
// options such as [WithBatchHandler] and [WithContentCacheBytes] apply; the
// batch size, depth bound and object format are taken from the checkpoint so
// batch boundaries stay stable.
func Resume(ctx context.Context, stateDir string, opts ...Option) (*Report, error) {
	cp, err := loadCheckpoint(stateDir)
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		batchSize:     cp.BatchSize,
		maxDeltaDepth: cp.MaxDeltaDepth,
		cacheBytes:    DefaultCacheBytes,
		cacheEntries:  DefaultCacheEntries,
		objectFormat:  cp.ObjectFormat,
		stateDir:      stateDir,
		now:           time.Now,
	}
	if cfg.batchSize <= 0 {
		cfg.batchSize = DefaultBatchSize
	}
	if cfg.maxDeltaDepth <= 0 {
		cfg.maxDeltaDepth = DefaultMaxDeltaDepth
	}
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}
	// The checkpoint owns the persisted geometry; never let a resume option
	// move batch boundaries or change the target directory.
	cfg.stateDir = stateDir
	if cp.ObjectFormat != "" {
		cfg.objectFormat = cp.ObjectFormat
	}
	return auditPackWithConfig(ctx, cp.Target.Path, cfg)
}

// auditPackWithConfig is the shared implementation for Pack and Resume.
func auditPackWithConfig(ctx context.Context, packPath string, cfg *Config) (*Report, error) {
	start := cfg.now()
	if packPath == "" {
		return nil, fmt.Errorf("%w: empty pack path", ErrPackNotFound)
	}
	absPack := absPath(packPath)
	fi, err := os.Stat(absPack)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrPackNotFound, packPath)
		}
		return nil, fmt.Errorf("stat pack %q: %w", packPath, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("%w: %q is a directory", ErrPackNotFound, packPath)
	}

	if cfg.stateDir == "" {
		d, mkErr := os.MkdirTemp("", "go-git-audit-pack-")
		if mkErr != nil {
			return nil, fmt.Errorf("create state directory: %w", mkErr)
		}
		cfg.stateDir = d
	}
	store, err := newBatchStore(cfg.stateDir)
	if err != nil {
		return nil, err
	}

	packSize := fi.Size()
	cp, resumed, err := loadOrInitCheckpoint(store, absPack, packSize, cfg, start)
	if err != nil {
		return nil, err
	}
	if resumed && cp.Status == RunCompleted {
		return loadCompletedReport(store, cp, cfg, start)
	}

	f, err := os.Open(absPack)
	if err != nil {
		return nil, fmt.Errorf("open pack %q: %w", absPack, err)
	}
	defer func() { _ = f.Close() }()

	spillDir := filepath.Join(cfg.stateDir, "cache")
	if err := os.MkdirAll(spillDir, 0o755); err != nil {
		return nil, fmt.Errorf("create cache directory: %w", err)
	}
	cache := newContentCache(cfg.cacheBytes, cfg.cacheEntries)
	defer cache.close()

	run := &packRun{
		cfg:      cfg,
		store:    store,
		cp:       cp,
		f:        f,
		packSize: packSize,
		start:    start,
		agg:      newPackAggregator(),
		cache:    cache,
		spillDir: spillDir,
	}

	// Rebuild aggregate state from committed batches when resuming so counts
	// and duplicate tracking include the already persisted prefix.
	if resumed {
		for _, m := range sortedBatches(cp) {
			if err := store.readRecords(m, run.agg.observe); err != nil {
				return nil, fmt.Errorf("replay committed batch %d: %w", m.Index, err)
			}
		}
	}

	run.discoverStructure()

	var runErr error
	if runErr = run.verifyPackChecksum(ctx); runErr == nil {
		runErr = store.saveCheckpoint(cp)
	}
	if runErr == nil {
		if run.plan != nil {
			runErr = run.runPlan(ctx)
		} else {
			runErr = run.runSequential(ctx)
		}
	}
	if runErr != nil {
		if errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) || ctxDone(ctx) {
			cp.Status = RunCanceled
			_ = store.saveCheckpoint(cp)
			rep := run.buildReport(true, false, resumed)
			_ = store.writeReport(rep)
			return rep, ctx.Err()
		}
		// A batch handler failure or a persistence error: keep the checkpoint
		// as-is (all committed batches are durable) and surface the error.
		cp.Status = RunFailed
		cp.Error = runErr.Error()
		_ = store.saveCheckpoint(cp)
		return nil, runErr
	}

	cp.Status = RunCompleted
	cp.NextOrdinal = cp.TotalOrdinals
	cp.Truncated = run.truncated
	if err := store.saveCheckpoint(cp); err != nil {
		return nil, err
	}
	rep := run.buildReport(false, run.truncated, resumed)
	if err := store.writeReport(rep); err != nil {
		return rep, fmt.Errorf("write report: %w", err)
	}
	return rep, nil
}

// loadOrInitCheckpoint loads an existing matching checkpoint or creates a
// fresh one and persists it.
func loadOrInitCheckpoint(store *batchStore, absPack string, size int64, cfg *Config, now time.Time) (*Checkpoint, bool, error) {
	cp, err := loadCheckpoint(store.dir)
	if err == nil {
		if cp.Target.Path != absPack || cp.Target.Size != size {
			return nil, false, fmt.Errorf("%w: checkpoint targets %s (%d bytes), but %s is %d bytes",
				ErrCheckpointMismatch, cp.Target.Path, cp.Target.Size, absPack, size)
		}
		if cp.BatchSize != cfg.batchSize || cp.MaxDeltaDepth != cfg.maxDeltaDepth {
			return nil, false, fmt.Errorf("%w: checkpoint geometry (batch=%d depth=%d) does not match options (batch=%d depth=%d)",
				ErrCheckpointMismatch, cp.BatchSize, cp.MaxDeltaDepth, cfg.batchSize, cfg.maxDeltaDepth)
		}
		if cfg.objectFormat == "" {
			cfg.objectFormat = cp.ObjectFormat
		} else if cp.ObjectFormat != "" && cfg.objectFormat != cp.ObjectFormat {
			return nil, false, fmt.Errorf("%w: checkpoint format %q does not match requested %q",
				ErrCheckpointMismatch, cp.ObjectFormat, cfg.objectFormat)
		}
		for _, m := range sortedBatches(cp) {
			if err := store.verifyBatch(m); err != nil {
				return nil, false, fmt.Errorf("verify committed batch %d: %w", m.Index, err)
			}
		}
		return cp, true, nil
	}
	if !errors.Is(err, ErrCheckpointNotFound) {
		return nil, false, err
	}
	cp = newCheckpoint(TargetFingerprint{Kind: "pack", Path: absPack, Size: size}, cfg, 0, 0, now)
	if cfg.objectFormat != "" {
		cp.ObjectFormat = cfg.objectFormat
	}
	if err := store.saveCheckpoint(cp); err != nil {
		return nil, false, err
	}
	return cp, false, nil
}

// loadCompletedReport returns the persisted report for a completed checkpoint,
// rebuilding it from batches if report.json is missing or unreadable.
func loadCompletedReport(store *batchStore, cp *Checkpoint, cfg *Config, start time.Time) (*Report, error) {
	if data, err := os.ReadFile(store.reportPath()); err == nil {
		var rep Report
		if json.Unmarshal(data, &rep) == nil && rep.SchemaVersion == SchemaVersion {
			return &rep, nil
		}
	}
	agg := newPackAggregator()
	for _, m := range sortedBatches(cp) {
		if err := store.readRecords(m, agg.observe); err != nil {
			return nil, err
		}
	}
	run := &packRun{cfg: cfg, store: store, cp: cp, start: start, agg: agg}
	rep := run.buildReport(false, cp.Truncated, true)
	_ = store.writeReport(rep)
	return rep, nil
}

// packRun carries one active audit execution.
type packRun struct {
	cfg      *Config
	store    *batchStore
	cp       *Checkpoint
	f        *os.File
	packSize int64
	start    time.Time

	plan     *plan
	idxIssue *Issue

	resolver *chainResolver
	agg      *packAggregator
	cache    *contentCache
	spillDir string

	truncated bool
	batchIdx  int
}

func (r *packRun) objectFormat() configfmt.ObjectFormat {
	if r.cfg.objectFormat == string(configfmt.SHA256) {
		return configfmt.SHA256
	}
	return configfmt.SHA1
}

func (r *packRun) idSize() int {
	if r.cfg.objectFormat == string(configfmt.SHA256) {
		return 32
	}
	return 20
}

// discoverStructure reads the pack header and the idx plan and records
// pack/index-level findings in the checkpoint.
func (r *packRun) discoverStructure() {
	cp := r.cp

	ph, hIssue := readPackHeaderAt(r.f, r.packSize)
	if hIssue != nil {
		r.addRunIssue(*hIssue)
	}
	cp.HeaderCount = ph.count

	idxPath, idxFound := findIndexPath(cp.Target.Path, r.cfg.indexPath)
	cp.IndexPath = idxPath
	if idxFound {
		p, idxIssue := loadPlan(idxPath, r.cfg.objectFormat)
		r.plan = p
		if idxIssue != nil {
			r.idxIssue = idxIssue
			r.addRunIssue(*idxIssue)
		}
		if p != nil {
			if r.cfg.objectFormat == "" {
				r.cfg.objectFormat = p.format
			}
			cp.ObjectFormat = p.format
			cp.IndexCount = p.count()
			ok := p.idxChecksumOK
			cp.IndexChecksumOK = &ok
			if ph.count != 0 && int(ph.count) != p.count() {
				r.addRunIssue(Issue{
					Code: CodeIndexCount, Severity: SeverityError, Offset: 12,
					Message: fmt.Sprintf("pack header declares %d objects but index has %d entries", ph.count, p.count()),
					Path:    idxPath,
				})
			}
		}
	} else if r.cfg.indexPath != "" {
		r.addRunIssue(Issue{
			Code: CodeIndexMalformed, Severity: SeverityError, Offset: -1, Path: r.cfg.indexPath,
			Message: fmt.Sprintf("requested index file %q does not exist", r.cfg.indexPath),
		})
	}

	if r.plan != nil {
		cp.TotalOrdinals = r.plan.count()
	} else {
		cp.TotalOrdinals = int(ph.count)
	}

	r.resolver = newChainResolver(r.f, r.packSize, r.plan, r.cfg, r.cfg.objectFormat, r.cache, r.spillDir)
}

func (r *packRun) addRunIssue(is Issue) {
	if is.Offset == 0 && is.Code != CodeIndexCount {
		is.Offset = -1
	}
	r.cp.Issues = append(r.cp.Issues, is)
}

// verifyPackChecksum streams the whole pack and compares the trailing hash.
// The result is stored in the checkpoint so a resume does not re-hash.
func (r *packRun) verifyPackChecksum(ctx context.Context) error {
	if r.cp.PackChecksum != nil {
		return nil
	}
	idSize := r.idSize()
	trailerOff := r.packSize - int64(idSize)
	if trailerOff < 12 {
		r.cp.PackChecksum = &ChecksumState{Algorithm: r.cfg.objectFormat, Offset: r.packSize}
		r.addRunIssue(Issue{
			Code: CodePackTooShort, Severity: SeverityError, Offset: 0, Path: r.cp.Target.Path,
			Message: fmt.Sprintf("pack is %d bytes, shorter than the 12-byte header plus %d-byte checksum", r.packSize, idSize),
		})
		return nil
	}

	algo := crypto.SHA1
	if r.cfg.objectFormat == string(configfmt.SHA256) {
		algo = crypto.SHA256
	}
	h := githash.New(algo)
	if _, err := r.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	buf := make([]byte, 1<<20)
	remaining := trailerOff
	for remaining > 0 {
		if ctxDone(ctx) {
			return ctx.Err()
		}
		want := min(remaining, int64(len(buf)))
		n, err := io.ReadFull(r.f, buf[:want])
		_, _ = h.Write(buf[:n])
		remaining -= int64(n)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				r.truncated = true
				r.addRunIssue(Issue{
					Code: CodePackTooShort, Severity: SeverityError, Offset: r.packSize, Path: r.cp.Target.Path,
					Message: fmt.Sprintf("pack ended after %d bytes while hashing up to trailer at offset %d: %v", r.packSize, trailerOff, err),
				})
				break
			}
			return fmt.Errorf("hash pack bytes: %w", err)
		}
	}

	actual := hex.EncodeToString(h.Sum(nil))
	trailer := make([]byte, idSize)
	if _, err := io.ReadFull(r.f, trailer); err != nil {
		r.truncated = true
		r.addRunIssue(Issue{
			Code: CodePackTooShort, Severity: SeverityError, Offset: trailerOff, Path: r.cp.Target.Path,
			Message: fmt.Sprintf("cannot read %d-byte pack checksum trailer at offset %d: %v", idSize, trailerOff, err),
		})
		r.cp.PackChecksum = &ChecksumState{Algorithm: r.cfg.objectFormat, Actual: actual, Offset: trailerOff}
		return nil
	}
	expected := hex.EncodeToString(trailer)
	ok := bytes.Equal(h.Sum(nil)[:idSize], trailer)
	cs := &ChecksumState{Algorithm: r.cfg.objectFormat, Actual: actual, Expected: expected, OK: ok, Offset: trailerOff}
	r.cp.PackChecksum = cs
	if !ok {
		r.addRunIssue(Issue{
			Code: CodePackChecksum, Severity: SeverityError, Offset: trailerOff, Path: r.cp.Target.Path,
			Message: fmt.Sprintf("pack checksum mismatch: computed %s, trailer %s", actual, expected),
		})
	}
	if r.plan != nil && len(r.plan.packChecksum) == idSize && !bytes.Equal(r.plan.packChecksum, trailer) {
		r.addRunIssue(Issue{
			Code: CodeIndexPackCheck, Severity: SeverityError, Offset: trailerOff, Path: r.cp.IndexPath,
			Message: fmt.Sprintf("index records pack checksum %x but pack trailer is %x", r.plan.packChecksum, trailer),
		})
	}
	return nil
}

func mustDecodeHex(s string, n int) []byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != n {
		return make([]byte, n)
	}
	return b
}

// runPlan processes ordinal ranges from the compact idx plan in fixed batches.
func (r *packRun) runPlan(ctx context.Context) error {
	total := r.plan.count()
	r.cp.TotalOrdinals = total
	start := r.cp.NextOrdinal
	r.batchIdx = len(r.cp.Batches)

	for start < total {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := minInt(start+r.cfg.batchSize, total)
		recs := make([]*ObjectRecord, 0, end-start)
		for ord := start; ord < end; ord++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			rec := r.auditPlanRecord(ord)
			r.agg.annotateDuplicate(rec, r.cp.Target.Path)
			finalizeStatus(rec)
			if err := r.agg.observe(rec); err != nil {
				return err
			}
			recs = append(recs, rec)
		}
		if err := r.commitBatch(start, end, recs); err != nil {
			return err
		}
		start = end
	}
	return nil
}

// commitBatch persists one batch, advances the checkpoint and invokes the
// optional handler. The batch is durable before the handler runs.
func (r *packRun) commitBatch(start, end int, recs []*ObjectRecord) error {
	meta, err := r.store.writeBatch(r.batchIdx, start, end, recs)
	if err != nil {
		return fmt.Errorf("write batch %d: %w", r.batchIdx, err)
	}
	r.cp.Batches = append(r.cp.Batches, meta)
	r.cp.NextOrdinal = end
	r.cp.Status = RunRunning
	if err := r.store.saveCheckpoint(r.cp); err != nil {
		return fmt.Errorf("save checkpoint after batch %d: %w", r.batchIdx, err)
	}
	r.batchIdx++
	if r.cfg.handler != nil {
		if err := r.cfg.handler(Batch{Meta: meta, Records: recs}); err != nil {
			return fmt.Errorf("batch handler: %w", err)
		}
	}
	return nil
}

// auditPlanRecord audits one ordinal from the idx-backed plan.
func (r *packRun) auditPlanRecord(ordinal int) *ObjectRecord {
	p := r.plan
	off := p.offsetAtOrdinal(ordinal)
	expectedID := p.hashAtOrdinal(ordinal)
	expectedCRC := p.crcAtOrdinal(ordinal)
	idSize := p.idSize

	rec := &ObjectRecord{
		Ordinal:       ordinal,
		Batch:         r.batchIdx,
		Offset:        off,
		ExpectedOID:   hexEncode(expectedID),
		ExpectedCRC32: expectedCRC,
		CRCMatch:      false,
		Status:        StatusOK,
	}

	end := r.packSize - int64(idSize)
	if ordinal+1 < p.count() {
		end = p.offsetAtOrdinal(ordinal + 1)
	}
	if end <= off || end > r.packSize {
		addRecordIssue(rec, CodeObjectTruncated, SeverityError, r.cp.Target.Path,
			fmt.Sprintf("entry range [%d,%d) is invalid for pack size %d", off, end, r.packSize))
		return rec
	}
	rec.CompressedSize = end - off

	// Raw-entry CRC32 (covers header + base ref + compressed payload).
	if crc, err := crc32Range(r.f, off, end); err != nil {
		addRecordIssue(rec, CodeInflate, SeverityError, r.cp.Target.Path,
			fmt.Sprintf("compute entry CRC at offset %d: %v", off, err))
	} else {
		rec.CRC32 = crc
		rec.CRCMatch = crc == expectedCRC
		if !rec.CRCMatch {
			addRecordIssue(rec, CodeCRCMismatch, SeverityError, r.cp.IndexPath,
				fmt.Sprintf("CRC32 mismatch at offset %d: entry %08x, index %08x", off, crc, expectedCRC))
		}
	}

	prefix, _ := readPrefixAt(r.f, off, 128)
	eh, herr := parseEntryHeader(prefix, off, idSize)
	if herr != nil {
		addRecordIssue(rec, CodeHeaderInvalid, SeverityError, r.cp.Target.Path,
			fmt.Sprintf("parse entry header at offset %d: %v", off, herr))
		return rec
	}
	rec.ContentOffset = eh.contentOff
	rec.DeclaredSize = int64(eh.size)
	rec.DiskType = eh.diskType.String()

	if eh.contentOff >= end {
		addRecordIssue(rec, CodeObjectTruncated, SeverityError, r.cp.Target.Path,
			fmt.Sprintf("payload offset %d is at or beyond entry end %d", eh.contentOff, end))
		return rec
	}

	if !eh.diskType.IsDelta() {
		r.auditPlainRecord(rec, &eh, end)
	} else {
		r.auditDeltaRecord(rec, &eh, end)
	}
	return rec
}

// auditPlainRecord streams a non-delta entry through the git object hasher.
// Its content is not retained: if a later delta chain needs this entry as a
// base, the chain resolver inflates and caches it on demand (with spill for
// oversized objects), keeping the auditor's working set bounded by the cache
// budget rather than by the largest object in the pack.
func (r *packRun) auditPlainRecord(rec *ObjectRecord, eh *entryHeader, end int64) {
	h := plumbing.NewHasher(r.objectFormat(), eh.diskType, int64(eh.size))
	if err := inflateEntry(r.f, eh.contentOff, end, int64(eh.size), h); err != nil {
		r.addInflateIssue(rec, eh, err)
		return
	}
	oid := h.Sum().Bytes()
	rec.OID = hexEncode(oid)
	rec.Size = int64(eh.size)
	rec.Type = eh.diskType.String()
	match := bytes.Equal(oid, mustDecodeHex(rec.ExpectedOID, len(oid)))
	rec.OIDMatch = &match
	if !match {
		addRecordIssue(rec, CodeOIDMismatch, SeverityError, r.cp.IndexPath,
			fmt.Sprintf("object ID mismatch at offset %d: recomputed %s, index %s", rec.Offset, rec.OID, rec.ExpectedOID))
	}
}

// auditDeltaRecord inflates the delta instruction stream and resolves the
// full chain to obtain the canonical identity, type, size and depth.
func (r *packRun) auditDeltaRecord(rec *ObjectRecord, eh *entryHeader, end int64) {
	delta, err := inflateEntryBytes(r.f, eh.contentOff, end, int64(eh.size))
	if err != nil {
		r.addInflateIssue(rec, eh, err)
		return
	}

	if eh.diskType == plumbing.OFSDeltaObject {
		rec.BaseOffset = rec.Offset - eh.ofsDistance
	}
	if len(eh.baseHash) > 0 {
		rec.BaseOID = hexEncode(eh.baseHash)
	}

	rc, err := r.resolver.resolveDelta(rec.Ordinal, rec.Offset, eh, delta)
	if err != nil {
		if ci, ok := errors.AsType[*chainIssue](err); ok {
			is := Issue{
				Code: ci.Code, Severity: ci.Severity, Message: ci.Message,
				Offset: ci.Offset, Ordinal: rec.Ordinal, ChainDepth: ci.Depth,
				Path: r.cp.Target.Path,
			}
			rec.Issues = append(rec.Issues, is)
		} else {
			addRecordIssue(rec, CodeDeltaInvalid, SeverityError, r.cp.Target.Path, err.Error())
		}
		return
	}

	rec.Type = rc.canonicalType.String()
	rec.Size = rc.size
	rec.ChainDepth = rc.depth
	rec.Chain = rc.steps
	rec.OID = hexEncode(rc.oid)
	if len(rc.immediateBaseOID) > 0 {
		rec.BaseOID = hexEncode(rc.immediateBaseOID)
	}
	match := bytes.Equal(rc.oid, mustDecodeHex(rec.ExpectedOID, len(rc.oid)))
	rec.OIDMatch = &match
	if !match {
		addRecordIssue(rec, CodeOIDMismatch, SeverityError, r.cp.IndexPath,
			fmt.Sprintf("delta object ID mismatch at offset %d: resolved %s, index %s", rec.Offset, rec.OID, rec.ExpectedOID))
	}
}

// addInflateIssue maps decompression/size failures to stable codes.
func (r *packRun) addInflateIssue(rec *ObjectRecord, eh *entryHeader, err error) {
	switch {
	case errors.Is(err, errInflatedSizeShort), errors.Is(err, errInflatedSizeLong):
		addRecordIssue(rec, CodeSizeMismatch, SeverityError, r.cp.Target.Path,
			fmt.Sprintf("declared size %d mismatch at offset %d: %v", eh.size, rec.Offset, err))
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF), isTruncationErr(err):
		r.truncated = true
		addRecordIssue(rec, CodeObjectTruncated, SeverityError, r.cp.Target.Path,
			fmt.Sprintf("truncated entry at offset %d: %v", rec.Offset, err))
	default:
		addRecordIssue(rec, CodeInflate, SeverityError, r.cp.Target.Path,
			fmt.Sprintf("inflate failed at offset %d: %v", rec.Offset, err))
	}
}

func isTruncationErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unexpected eof") || strings.Contains(msg, "early eof") ||
		strings.Contains(msg, "truncated") || strings.Contains(msg, "unexpected end")
}

func addRecordIssue(rec *ObjectRecord, code string, sev Severity, path, msg string) {
	rec.Issues = append(rec.Issues, Issue{
		Code: code, Severity: sev, Message: msg,
		Offset: rec.Offset, Ordinal: rec.Ordinal,
		OID: rec.OID, ExpectedOID: rec.ExpectedOID, Path: path,
	})
}

func finalizeStatus(rec *ObjectRecord) {
	for i := range rec.Issues {
		if rec.Issues[i].Severity == SeverityError {
			rec.Status = StatusInvalid
			return
		}
	}
	rec.Status = StatusOK
}

// packAggregator accumulates report counters and the duplicate map.
type packAggregator struct {
	typeCounts   map[string]int
	diskCounts   map[string]int
	depthDist    map[int]int
	oidFirst     map[[32]byte]int32
	unique       map[[32]byte]struct{}
	errCount     int
	warnCount    int
	objectCount  int
	validCount   int
	invalidCount int
	totalSize    int64
	firstIssue   *Issue
}

func newPackAggregator() *packAggregator {
	return &packAggregator{
		typeCounts: make(map[string]int),
		diskCounts: make(map[string]int),
		depthDist:  make(map[int]int),
		oidFirst:   make(map[[32]byte]int32),
		unique:     make(map[[32]byte]struct{}),
	}
}

func oidKey(hexOID string) [32]byte {
	var key [32]byte
	b, err := hex.DecodeString(hexOID)
	if err != nil || len(b) > 32 {
		return sha256Key([]byte(hexOID))
	}
	copy(key[:], b)
	return key
}

// annotateDuplicate adds CodeDuplicateObject to the later occurrence of an
// OID and records the first ordinal.
func (a *packAggregator) annotateDuplicate(rec *ObjectRecord, packPath string) {
	if rec.OID == "" {
		return
	}
	key := oidKey(rec.OID)
	if first, ok := a.oidFirst[key]; ok && int(first) != rec.Ordinal {
		rec.Issues = append(rec.Issues, Issue{
			Code: CodeDuplicateObject, Severity: SeverityError,
			Message: fmt.Sprintf("object %s duplicated at ordinal %d offset %d; first occurrence at ordinal %d",
				rec.OID, rec.Ordinal, rec.Offset, first),
			Offset: rec.Offset, Ordinal: rec.Ordinal, OID: rec.OID, Path: packPath,
		})
		return
	}
	a.oidFirst[key] = int32(rec.Ordinal)
}

// observe folds a finalized record into the aggregate counters. It is used
// for live records and for replaying committed batches on resume.
func (a *packAggregator) observe(rec *ObjectRecord) error {
	a.objectCount++
	if rec.Status == StatusInvalid {
		a.invalidCount++
	} else {
		a.validCount++
	}
	if rec.Type != "" {
		a.typeCounts[rec.Type]++
	}
	if rec.DiskType != "" {
		a.diskCounts[rec.DiskType]++
	}
	if rec.ChainDepth > 0 {
		a.depthDist[rec.ChainDepth]++
	}
	if rec.Size > 0 {
		a.totalSize += rec.Size
	}
	if rec.OID != "" {
		key := oidKey(rec.OID)
		a.unique[key] = struct{}{}
		if _, ok := a.oidFirst[key]; !ok {
			a.oidFirst[key] = int32(rec.Ordinal)
		}
	}
	for i := range rec.Issues {
		is := rec.Issues[i]
		switch is.Severity {
		case SeverityError:
			a.errCount++
		case SeverityWarning:
			a.warnCount++
		}
		cp := is
		if a.firstIssue == nil || issueEarlier(&cp, a.firstIssue) {
			a.firstIssue = &cp
		}
	}
	return nil
}

// issueEarlier orders located findings by pack offset, then ordinal. Offset
// -1 (no pack location) sorts last.
func issueEarlier(a, b *Issue) bool {
	ao, bo := a.Offset, b.Offset
	if ao < 0 {
		ao = 1<<62 - 1
	}
	if bo < 0 {
		bo = 1<<62 - 1
	}
	if ao != bo {
		return ao < bo
	}
	if a.Ordinal != b.Ordinal {
		return a.Ordinal < b.Ordinal
	}
	return a.Code < b.Code
}

func earliestIssue(issues []Issue, current *Issue) *Issue {
	var best *Issue
	if current != nil {
		cp := *current
		best = &cp
	}
	for i := range issues {
		is := issues[i]
		if best == nil || issueEarlier(&is, best) {
			cp := is
			best = &cp
		}
	}
	return best
}

// buildReport assembles the public Report from the live aggregator and
// checkpoint.
func (r *packRun) buildReport(canceled, truncated, resumed bool) *Report {
	cp := r.cp
	a := r.agg
	indexOK := cp.IndexChecksumOK

	pr := &PackReport{
		Kind:                   "pack",
		Path:                   cp.Target.Path,
		Size:                   cp.Target.Size,
		IndexPath:              cp.IndexPath,
		ObjectFormat:           r.cfg.objectFormat,
		HeaderCount:            cp.HeaderCount,
		IndexCount:             cp.IndexCount,
		ObjectCount:            a.objectCount,
		ValidCount:             a.validCount,
		InvalidCount:           a.invalidCount,
		UniqueCount:            len(a.unique),
		TypeCounts:             a.typeCounts,
		DiskTypeCounts:         a.diskCounts,
		ChainDepthDistribution: a.depthDist,
		ChainDepthMax:          maxDepth(a.depthDist),
		ContentSizeTotal:       a.totalSize,
		PackChecksum:           cp.PackChecksum,
		IndexChecksumOK:        indexOK,
		Batches:                cp.Batches,
		Issues:                 cp.Issues,
		FirstIssue:             earliestIssue(cp.Issues, a.firstIssue),
		ErrorCount:             a.errCount + countSeverity(cp.Issues, SeverityError),
		WarningCount:           a.warnCount + countSeverity(cp.Issues, SeverityWarning),
		Completed:              !canceled,
		Truncated:              truncated || cp.Truncated,
	}

	rep := &Report{
		SchemaVersion: SchemaVersion,
		Kind:          "pack",
		CreatedAt:     r.cfg.now().UTC(),
		Target:        cp.Target.Path,
		StateDir:      r.cfg.stateDir,
		Completed:     !canceled,
		Canceled:      canceled,
		Resumed:       resumed,
		Pack:          pr,
		Summary: Summary{
			PackCount:     1,
			ObjectCount:   pr.ObjectCount,
			ValidCount:    pr.ValidCount,
			InvalidCount:  pr.InvalidCount,
			UniqueCount:   pr.UniqueCount,
			ErrorCount:    pr.ErrorCount,
			WarningCount:  pr.WarningCount,
			ChainDepthMax: pr.ChainDepthMax,
			BytesAudited:  cp.Target.Size,
			DurationMS:    time.Since(r.start).Milliseconds(),
		},
		FirstError: firstErrorAcross(pr.FirstIssue, cp.Issues),
	}
	return rep
}

func firstErrorAcross(first *Issue, runIssues []Issue) *Issue {
	var best *Issue
	if first != nil && first.Severity == SeverityError {
		cp := *first
		best = &cp
	}
	for i := range runIssues {
		is := runIssues[i]
		if is.Severity != SeverityError {
			continue
		}
		if best == nil || issueEarlier(&is, best) {
			cp := is
			best = &cp
		}
	}
	return best
}

func countSeverity(issues []Issue, sev Severity) int {
	n := 0
	for i := range issues {
		if issues[i].Severity == sev {
			n++
		}
	}
	return n
}

func maxDepth(dist map[int]int) int {
	m := 0
	for d := range dist {
		if d > m {
			m = d
		}
	}
	return m
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
