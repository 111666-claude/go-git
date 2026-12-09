package audit

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-git/go-git/v6/plumbing"
	configfmt "github.com/go-git/go-git/v6/plumbing/format/config"
)

// Repository audits every pack under <repo>/objects/pack and every loose
// object under <repo>/objects/xx/... . repoDir may be a working tree root
// (containing .git) or a Git directory itself (containing objects/).
//
// Each pack gets its own state subdirectory under WithStateDir, so pack
// audits are independently resumable: a completed pack is loaded from its
// report on a later repository run? (Currently each pack run resumes its
// checkpoint; a completed pack returns its persisted report immediately.)
// Loose objects are verified in batches but without a resume checkpoint;
// cancellation preserves the loose batch files written so far.
func Repository(ctx context.Context, repoDir string, opts ...Option) (*Report, error) {
	cfg := &Config{}
	for _, opt := range opts {
		if opt != nil {
			if err := opt(cfg); err != nil {
				return nil, err
			}
		}
	}
	cfg.withDefaults()
	start := cfg.now()

	gitDir, err := locateGitDir(repoDir)
	if err != nil {
		return nil, err
	}
	stateRoot := cfg.stateDir
	if stateRoot == "" {
		d, mkErr := os.MkdirTemp("", "go-git-audit-repo-")
		if mkErr != nil {
			return nil, fmt.Errorf("create state directory: %w", mkErr)
		}
		stateRoot = d
		cfg.stateDir = stateRoot
	}
	if err := os.MkdirAll(filepath.Join(stateRoot, "packs"), 0o755); err != nil {
		return nil, err
	}

	rep := &Report{
		SchemaVersion: SchemaVersion,
		Kind:          "repository",
		CreatedAt:     cfg.now().UTC(),
		Target:        repoDir,
		StateDir:      stateRoot,
	}

	packPattern := filepath.Join(gitDir, "objects", "pack", "pack-*.pack")
	packPaths, err := filepath.Glob(packPattern)
	if err != nil {
		return nil, fmt.Errorf("enumerate packs: %w", err)
	}
	sort.Strings(packPaths)

	for _, packPath := range packPaths {
		if err := ctx.Err(); err != nil {
			rep.Completed = false
			rep.Canceled = true
			return rep, err
		}
		base := strings.TrimSuffix(filepath.Base(packPath), ".pack")
		packState := filepath.Join(stateRoot, "packs", base)
		sub := *cfg
		sub.stateDir = packState
		// Each pack owns its checkpoint geometry; the copied config keeps the
		// caller's batch size, depth bound, cache and handler.
		pr, err := auditPackWithConfig(ctx, packPath, &sub)
		if err != nil {
			if ctxDone(ctx) {
				rep.Completed = false
				rep.Canceled = true
				rep.Summary = summarizeRepository(rep, start)
				return rep, ctx.Err()
			}
			return rep, err
		}
		if pr.Pack != nil {
			rep.Packs = append(rep.Packs, pr.Pack)
		}
	}

	loose, err := auditLooseObjects(ctx, gitDir, stateRoot, cfg)
	if err != nil {
		if ctxDone(ctx) {
			rep.Completed = false
			rep.Canceled = true
			rep.Loose = loose
			rep.Summary = summarizeRepository(rep, start)
			return rep, ctx.Err()
		}
		return rep, err
	}
	rep.Loose = loose
	rep.Completed = true
	rep.Summary = summarizeRepository(rep, start)
	rep.FirstError = earliestRepoError(rep)

	data, err := json.MarshalIndent(rep, "", "  ")
	if err == nil {
		tmp := filepath.Join(stateRoot, "report.json.tmp")
		if werr := os.WriteFile(tmp, data, 0o644); werr == nil {
			_ = os.Rename(tmp, filepath.Join(stateRoot, "report.json"))
		}
	}
	return rep, nil
}

// locateGitDir resolves the Git object directory for a repository path.
func locateGitDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat repository path %q: %w", dir, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%q is not a directory", dir)
	}
	if _, err := os.Stat(filepath.Join(abs, "objects")); err == nil {
		return abs, nil
	}
	gitPath := filepath.Join(abs, ".git")
	if fi, err := os.Stat(gitPath); err == nil {
		if fi.IsDir() {
			return gitPath, nil
		}
		if b, err := os.ReadFile(gitPath); err == nil {
			line := strings.TrimSpace(string(b))
			if rest, ok := strings.CutPrefix(line, "gitdir:"); ok {
				target := strings.TrimSpace(rest)
				if !filepath.IsAbs(target) {
					target = filepath.Join(abs, target)
				}
				if _, err := os.Stat(filepath.Join(target, "objects")); err == nil {
					return target, nil
				}
				return target, nil
			}
		}
	}
	return "", fmt.Errorf("no Git object directory (objects/) found under %q", dir)
}

// summarizeRepository aggregates pack and loose reports.
func summarizeRepository(rep *Report, start time.Time) Summary {
	s := Summary{PackCount: len(rep.Packs), DurationMS: time.Since(start).Milliseconds()}
	for _, pr := range rep.Packs {
		s.ObjectCount += pr.ObjectCount
		s.ValidCount += pr.ValidCount
		s.InvalidCount += pr.InvalidCount
		s.UniqueCount += pr.UniqueCount
		s.ErrorCount += pr.ErrorCount
		s.WarningCount += pr.WarningCount
		if pr.ChainDepthMax > s.ChainDepthMax {
			s.ChainDepthMax = pr.ChainDepthMax
		}
		s.BytesAudited += pr.Size
	}
	if rep.Loose != nil {
		s.LooseCount = rep.Loose.ObjectCount
		s.ObjectCount += rep.Loose.ObjectCount
		s.ValidCount += rep.Loose.ValidCount
		s.InvalidCount += rep.Loose.InvalidCount
		s.ErrorCount += rep.Loose.ErrorCount
		s.WarningCount += rep.Loose.WarningCount
	}
	return s
}

func earliestRepoError(rep *Report) *Issue {
	var best *Issue
	consider := func(is *Issue) {
		if is == nil || is.Severity != SeverityError {
			return
		}
		if best == nil || issueEarlier(is, best) {
			cp := *is
			best = &cp
		}
	}
	for _, pr := range rep.Packs {
		consider(pr.FirstIssue)
		for i := range pr.Issues {
			is := pr.Issues[i]
			consider(&is)
		}
	}
	if rep.Loose != nil {
		consider(rep.Loose.FirstIssue)
		for i := range rep.Loose.Issues {
			is := rep.Loose.Issues[i]
			consider(&is)
		}
	}
	return best
}

// auditLooseObjects verifies all loose objects and writes batch JSONL under
// stateRoot/loose/batches.
func auditLooseObjects(ctx context.Context, gitDir, stateRoot string, cfg *Config) (*LooseReport, error) {
	looseDir := filepath.Join(gitDir, "objects")
	store, err := newBatchStore(filepath.Join(stateRoot, "loose"))
	if err != nil {
		return nil, err
	}
	lr := &LooseReport{Root: looseDir, TypeCounts: map[string]int{}}

	var paths []string
	err = filepath.WalkDir(looseDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries; reported per-file below where possible
		}
		if d.IsDir() {
			// Only the two-hex shard directories contain objects.
			rel, rerr := filepath.Rel(looseDir, path)
			if rerr == nil && rel != "." && len(filepath.Base(path)) == 2 {
				return nil
			}
			return nil
		}
		rel, rerr := filepath.Rel(looseDir, path)
		if rerr != nil {
			return nil
		}
		parts := strings.SplitN(filepath.ToSlash(rel), "/", 2)
		if len(parts) != 2 || len(parts[0]) != 2 {
			return nil
		}
		name := parts[1]
		if (len(name) != 38 && len(name) != 62) || !isHex(name) {
			return nil
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)

	var recs []*ObjectRecord
	batchIndex := 0
	ordinal := 0
	flush := func(end int) error {
		if len(recs) == 0 {
			return nil
		}
		meta, werr := store.writeBatch(batchIndex, ordinal-len(recs), end, recs)
		if werr != nil {
			return werr
		}
		lr.Batches = append(lr.Batches, meta)
		batchIndex++
		recs = nil
		return nil
	}

	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			_ = flush(ordinal)
			lr.Completed = false
			return lr, err
		}
		rel, _ := filepath.Rel(looseDir, path)
		parts := strings.SplitN(filepath.ToSlash(rel), "/", 2)
		expectedOID := parts[0] + parts[1]
		rec := verifyLooseFile(path, expectedOID, cfg.objectFormat)
		rec.Ordinal = ordinal
		rec.Batch = batchIndex
		finalizeStatus(rec)
		lr.ObjectCount++
		if rec.Status == StatusInvalid {
			lr.InvalidCount++
		} else {
			lr.ValidCount++
		}
		if rec.Type != "" {
			lr.TypeCounts[rec.Type]++
		}
		for i := range rec.Issues {
			is := rec.Issues[i]
			if is.Severity == SeverityError {
				lr.ErrorCount++
				if lr.FirstIssue == nil || issueEarlier(&is, lr.FirstIssue) {
					cp := is
					lr.FirstIssue = &cp
				}
				lr.Issues = append(lr.Issues, is)
			} else {
				lr.WarningCount++
			}
		}
		recs = append(recs, rec)
		ordinal++
		if len(recs) >= cfg.batchSize {
			if err := flush(ordinal); err != nil {
				return lr, err
			}
		}
	}
	if err := flush(ordinal); err != nil {
		return lr, err
	}
	lr.Completed = true
	return lr, nil
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// verifyLooseFile audits one loose object file.
func verifyLooseFile(path, expectedOID, formatName string) *ObjectRecord {
	idSize := len(expectedOID) / 2
	format := configfmt.SHA1
	if idSize == 32 || formatName == string(configfmt.SHA256) {
		format = configfmt.SHA256
	}
	rec := &ObjectRecord{Offset: -1, ExpectedOID: expectedOID, Status: StatusOK, CRCMatch: true}

	f, err := os.Open(path)
	if err != nil {
		addRecordIssue(rec, CodeLooseObject, SeverityError, path, fmt.Sprintf("open loose object: %v", err))
		return rec
	}
	defer func() { _ = f.Close() }()

	zr, err := zlib.NewReader(f)
	if err != nil {
		addRecordIssue(rec, CodeLooseObject, SeverityError, path, fmt.Sprintf("loose object is not zlib compressed: %v", err))
		return rec
	}
	defer func() { _ = zr.Close() }()

	vw := &looseHeaderWriter{format: format}
	if _, err := io.Copy(vw, zr); err != nil {
		addRecordIssue(rec, CodeLooseObject, SeverityError, path, fmt.Sprintf("inflate loose object: %v", err))
		return rec
	}
	if vw.typ == plumbing.InvalidObject {
		addRecordIssue(rec, CodeLooseObject, SeverityError, path, "loose object has no valid type/size header")
		return rec
	}
	if vw.contentN != vw.size {
		addRecordIssue(rec, CodeSizeMismatch, SeverityError, path,
			fmt.Sprintf("loose object size mismatch: header %d, content %d", vw.size, vw.contentN))
	}
	oid := vw.hasher.Sum().Bytes()
	rec.OID = hexEncode(oid)
	rec.Type = vw.typ.String()
	rec.DiskType = vw.typ.String()
	rec.DeclaredSize = vw.size
	rec.Size = vw.contentN
	match := bytes.Equal(oid, mustDecodeHex(expectedOID, len(oid)))
	rec.OIDMatch = &match
	if !match {
		addRecordIssue(rec, CodeOIDMismatch, SeverityError, path,
			fmt.Sprintf("loose object ID mismatch: recomputed %s, path %s", rec.OID, expectedOID))
	}
	return rec
}

// looseHeaderWriter parses the `<type> <size>\0` prefix of a loose object and
// feeds the content to the Git object hasher without buffering the content.
type looseHeaderWriter struct {
	format     configfmt.ObjectFormat
	hasher     plumbing.Hasher
	headerBuf  bytes.Buffer
	phase      int // 0 = header, 1 = content
	typ        plumbing.ObjectType
	size       int64
	contentN   int64
	headerDone bool
}

func (w *looseHeaderWriter) Write(p []byte) (int, error) {
	if w.phase == 0 {
		w.headerBuf.Write(p)
		raw := w.headerBuf.Bytes()
		head, restAfterNul, found := bytes.Cut(raw, []byte{0})
		if !found {
			if w.headerBuf.Len() > 256 {
				return 0, fmt.Errorf("loose object header too long")
			}
			return len(p), nil
		}
		header := string(head)
		parts := strings.SplitN(header, " ", 2)
		if len(parts) != 2 {
			return 0, fmt.Errorf("invalid loose object header %q", header)
		}
		typ, err := plumbing.ParseObjectType(parts[0])
		if err != nil || !typ.Valid() {
			return 0, fmt.Errorf("invalid loose object type %q", parts[0])
		}
		size, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || size < 0 {
			return 0, fmt.Errorf("invalid loose object size %q", parts[1])
		}
		w.typ = typ
		w.size = size
		w.hasher = plumbing.NewHasher(w.format, typ, size)
		w.phase = 1
		w.headerDone = true
		rest := restAfterNul
		if len(rest) > 0 {
			if _, err := w.hasher.Write(rest); err != nil {
				return 0, err
			}
			w.contentN += int64(len(rest))
		}
		return len(p), nil
	}
	if _, err := w.hasher.Write(p); err != nil {
		return 0, err
	}
	w.contentN += int64(len(p))
	return len(p), nil
}
