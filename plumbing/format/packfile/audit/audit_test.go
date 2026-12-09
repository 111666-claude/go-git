package audit

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	fixtures "github.com/go-git/go-git-fixtures/v6"
	"github.com/stretchr/testify/require"

	"github.com/go-git/go-git/v6/plumbing"
)

// richSpecs builds a pack covering plain objects of every type, an OFS delta
// chain of depth 4 with distinct resolved contents and an internal REF delta.
func richSpecs(t *testing.T) []entrySpec {
	t.Helper()
	blob0 := []byte("the quick brown fox jumps over the lazy dog\n")
	blob1 := bytesRepeat("pack-audit-plain-blob-", 64)
	treeContent := []byte("100644 blob 0123456789abcdef0123456789abcdef01234567\tfile.txt\n")
	commitContent := []byte("tree 1111111111111111111111111111111111111111\nauthor A <a@example.com> 1700000000 +0000\ncommitter A <a@example.com> 1700000000 +0000\n\ninitial\n")
	tagContent := []byte("object 2222222222222222222222222222222222222222\ntype commit\ntag v1.0\ntagger A <a@example.com> 1700000000 +0000\n\nrelease\n")

	specs := []entrySpec{
		{kind: "plain", objType: plumbing.BlobObject, payload: blob0},
		{kind: "plain", objType: plumbing.BlobObject, payload: blob1},
		{kind: "plain", objType: plumbing.TreeObject, payload: treeContent},
		{kind: "plain", objType: plumbing.CommitObject, payload: commitContent},
		{kind: "plain", objType: plumbing.TagObject, payload: tagContent},
	}

	// Depth-4 OFS chain rooted at a dedicated blob (ordinal 5). Each delta
	// is insert-only, so its declared source size is the length of its
	// immediate predecessor's resolved content.
	root := bytesRepeat("chain-root-content-", 32)
	specs = append(specs, entrySpec{kind: "plain", objType: plumbing.BlobObject, payload: root})
	prevLen := len(root)
	for depth := 1; depth <= 4; depth++ {
		target := []byte(bytesRepeat("chain-level-"+itoa(depth)+"-", 20))
		delta := encodeInsertDelta(prevLen, target)
		oid := gitObjectHash(t, plumbing.BlobObject, target, 20)
		specs = append(specs, entrySpec{
			kind: "ofs", objType: plumbing.BlobObject, payload: delta,
			base: len(specs) - 1, oid: oid,
		})
		prevLen = len(target)
	}

	// A REF delta referencing the first plain blob (ordinal 0).
	refTarget := []byte("ref-delta-resolved-target-content\n")
	refDelta := encodeInsertDelta(len(blob0), refTarget)
	refOID := gitObjectHash(t, plumbing.BlobObject, refTarget, 20)
	specs = append(specs, entrySpec{
		kind: "ref", objType: plumbing.BlobObject, payload: refDelta,
		base: 0, oid: refOID,
	})
	return specs
}

func bytesRepeat(s string, n int) []byte {
	out := make([]byte, 0, len(s)*n)
	for range n {
		out = append(out, s...)
	}
	return out
}

func TestAuditBuiltPackMatchesGitVerifyPack(t *testing.T) {
	t.Parallel()
	gitAvailable(t)
	specs := richSpecs(t)
	bp := buildPack(t, specs, 20)

	rep, records, _ := auditWithRecords(t, bp.packPath, WithBatchSize(4))
	require.True(t, rep.OK(), "report should be clean: %+v", rep.Pack.Issues)
	require.Equal(t, len(specs), len(records))
	require.Equal(t, len(specs), rep.Pack.ObjectCount)
	require.Equal(t, len(specs), rep.Pack.ValidCount)
	require.Equal(t, 0, rep.Pack.InvalidCount)
	require.True(t, rep.Pack.PackChecksum.OK)
	require.True(t, *rep.Pack.IndexChecksumOK)
	require.Equal(t, len(bp.entries), rep.Pack.IndexCount)

	// Resolved canonical types: two plain blobs, the chain root blob and the
	// five delta records all resolve to blob; plus one tree, commit and tag.
	require.Equal(t, 8, rep.Pack.TypeCounts["blob"])
	require.Equal(t, 1, rep.Pack.TypeCounts["tree"])
	require.Equal(t, 1, rep.Pack.TypeCounts["commit"])
	require.Equal(t, 1, rep.Pack.TypeCounts["tag"])
	// Chain depth distribution: the first OFS link and the REF delta are both
	// depth 1; the remaining OFS links are depths 2..4.
	require.Equal(t, 2, rep.Pack.ChainDepthDistribution[1])
	for d := 2; d <= 4; d++ {
		require.Equal(t, 1, rep.Pack.ChainDepthDistribution[d], "depth %d", d)
	}
	require.Equal(t, 4, rep.Pack.ChainDepthMax)

	gitRecs := runGitVerifyPack(t, bp.idxPath)
	assertRecordsMatchGit(t, records, gitRecs)

	// Batch boundaries: 11 records with batch size 4 -> [4, 4, 3].
	require.Len(t, rep.Pack.Batches, 3)
	require.Equal(t, 4, rep.Pack.Batches[0].Count)
	require.Equal(t, 4, rep.Pack.Batches[1].Count)
	require.Equal(t, 3, rep.Pack.Batches[2].Count)
}

func TestAuditBatchFilesAndIteration(t *testing.T) {
	t.Parallel()
	specs := richSpecs(t)
	bp := buildPack(t, specs, 20)
	_, records, stateDir := auditWithRecords(t, bp.packPath, WithBatchSize(3))

	// ReadRecords reconstructs the same ordered records from JSONL.
	onDisk, err := ReadRecords(stateDir)
	require.NoError(t, err)
	require.Len(t, onDisk, len(records))
	for i := range records {
		require.Equal(t, records[i].Ordinal, onDisk[i].Ordinal)
		require.Equal(t, records[i].OID, onDisk[i].OID)
		require.Equal(t, records[i].ChainDepth, onDisk[i].ChainDepth)
	}

	rep, err := LoadReport(stateDir)
	require.NoError(t, err)
	require.Equal(t, SchemaVersion, rep.SchemaVersion)
	require.Equal(t, len(records), rep.Pack.ObjectCount)
}

func TestAuditFixturePacks(t *testing.T) {
	t.Parallel()
	fxs := fixtures.ByTag("packfile-entries")
	require.NotEmpty(t, fxs)

	checked := 0
	for _, f := range fxs {
		if checked >= 6 {
			break
		}
		format := f.ObjectFormat
		hashSize := 20
		if format == "sha256" {
			hashSize = 32
		}
		packFile, err := f.Packfile()
		require.NoError(t, err)
		idxFile, err := f.Idx()
		require.NoError(t, err)

		dir := t.TempDir()
		packPath := filepath.Join(dir, "pack-fixture.pack")
		idxPath := filepath.Join(dir, "pack-fixture.idx")
		copyFile(t, packPath, packFile)
		copyFile(t, idxPath, idxFile)
		_ = packFile.Close()
		_ = idxFile.Close()

		opts := []Option{WithBatchSize(64)}
		if format == "sha256" {
			opts = append(opts, WithObjectFormat("sha256"))
		}
		rep, records, _ := auditWithRecords(t, packPath, opts...)
		require.Equal(t, rep.Pack.IndexCount, rep.Pack.ObjectCount,
			"fixture %s: every idx entry must produce a record", f.PackfileHash)
		require.True(t, rep.Pack.PackChecksum.OK, "fixture %s pack checksum", f.PackfileHash)
		require.True(t, *rep.Pack.IndexChecksumOK, "fixture %s idx checksum", f.PackfileHash)
		for _, rec := range records {
			require.Equal(t, StatusOK, rec.Status,
				"fixture %s record ordinal %d offset %d: %+v", f.PackfileHash, rec.Ordinal, rec.Offset, rec.Issues)
			require.NotEmpty(t, rec.OID)
			require.NotNil(t, rec.OIDMatch)
			require.True(t, *rec.OIDMatch, "fixture %s oid mismatch at %d", f.PackfileHash, rec.Offset)
			require.Len(t, rec.OID, hashSize*2)
		}
		checked++
	}
	require.Greater(t, checked, 0)
}

func TestRepositoryWithLooseObject(t *testing.T) {
	t.Parallel()
	specs := richSpecs(t)
	bp := buildPack(t, specs, 20)

	repoDir := t.TempDir()
	packDir := filepath.Join(repoDir, "objects", "pack")
	require.NoError(t, os.MkdirAll(packDir, 0o755))
	packDst := filepath.Join(packDir, "pack-abc.pack")
	idxDst := filepath.Join(packDir, "pack-abc.idx")
	copyFile(t, packDst, mustOpen(t, bp.packPath))
	copyFile(t, idxDst, mustOpen(t, bp.idxPath))

	// Add one valid loose blob: zlib("<type> <size>\0<content>").
	looseContent := []byte("loose object payload\n")
	looseOID := gitObjectHash(t, plumbing.BlobObject, looseContent, 20)
	looseHex := hex.EncodeToString(looseOID)
	shard := filepath.Join(repoDir, "objects", looseHex[:2])
	require.NoError(t, os.MkdirAll(shard, 0o755))
	loosePath := filepath.Join(shard, looseHex[2:])
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	header := "blob " + itoa(len(looseContent)) + "\x00"
	_, err := zw.Write([]byte(header))
	require.NoError(t, err)
	_, err = zw.Write(looseContent)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	require.NoError(t, os.WriteFile(loosePath, zb.Bytes(), 0o644))

	stateDir := filepath.Join(t.TempDir(), "audit-state")
	rep, err := Repository(context.Background(), repoDir, WithStateDir(stateDir), WithBatchSize(8))
	require.NoError(t, err)
	require.True(t, rep.Completed)
	require.Len(t, rep.Packs, 1)
	require.NotNil(t, rep.Loose)
	require.Equal(t, 1, rep.Loose.ObjectCount)
	require.Equal(t, 1, rep.Loose.ValidCount)
	require.Equal(t, len(specs), rep.Packs[0].ObjectCount)
	require.Equal(t, len(specs)+1, rep.Summary.ObjectCount)
	require.True(t, rep.OK(), "unexpected findings: %+v", rep.FirstError)
}

// TestAuditSnapshotPackIfPresent cross-checks the checkout's own pack when the
// test runs inside the go-git repository (used by the project's own CI/dev
// workflow). It is skipped in a bare module-cache checkout.
func TestAuditSnapshotPackIfPresent(t *testing.T) {
	t.Parallel()
	gitAvailable(t)
	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok)
	// .../plumbing/format/packfile/audit/audit_test.go -> repo root.
	root := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "..", ".."))
	matches, err := filepath.Glob(filepath.Join(root, ".git", "objects", "pack", "pack-*.idx"))
	require.NoError(t, err)
	if len(matches) == 0 {
		t.Skip("no snapshot pack in checkout")
	}
	idxPath := matches[0]
	packPath := strings.TrimSuffix(idxPath, ".idx") + ".pack"
	if _, err := os.Stat(packPath); err != nil {
		t.Skip("snapshot pack missing")
	}
	rep, records, _ := auditWithRecords(t, packPath, WithBatchSize(1024))
	require.True(t, rep.OK(), "snapshot pack audit had errors: %+v", rep.Pack.FirstIssue)
	gitRecs := runGitVerifyPack(t, idxPath)
	assertRecordsMatchGit(t, records, gitRecs)
}

func copyFile(t *testing.T, dst string, src io.Reader) {
	t.Helper()
	f, err := os.Create(dst)
	require.NoError(t, err)
	defer f.Close()
	_, err = io.Copy(f, src)
	require.NoError(t, err)
}

func mustOpen(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	return f
}
