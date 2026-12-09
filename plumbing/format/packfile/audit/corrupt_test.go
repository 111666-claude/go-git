package audit

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/go-git/go-git/v6/plumbing"
)

// plainPackSpecs builds n distinct plain blobs of varied sizes.
func plainPackSpecs(n int, seed byte) []entrySpec {
	specs := make([]entrySpec, n)
	for i := range n {
		size := 64 + (i*37)%4096
		content := make([]byte, size)
		for j := range content {
			content[j] = byte((i*131 + j*17 + int(seed)) & 0xff)
		}
		specs[i] = entrySpec{kind: "plain", objType: plumbing.BlobObject, payload: content}
	}
	return specs
}

func recordCodes(rec *ObjectRecord) map[string]bool {
	out := map[string]bool{}
	for _, is := range rec.Issues {
		out[is.Code] = true
	}
	return out
}

func TestCorruptTruncationPreservesBatchesAndLocatesDamage(t *testing.T) {
	t.Parallel()
	specs := plainPackSpecs(40, 1)
	bp := buildPack(t, specs, 20)
	bp.truncatePack(t, 0.45)

	rep, records, stateDir := auditWithRecords(t, bp.packPath, WithBatchSize(8))
	require.True(t, rep.HasErrors())
	require.NotNil(t, rep.FirstError)

	// Every ordinal still produced a record and every batch is on disk.
	require.Len(t, records, 40)
	onDisk, err := ReadRecords(stateDir)
	require.NoError(t, err)
	require.Len(t, onDisk, 40)
	require.Len(t, rep.Pack.Batches, 5)
	for _, meta := range rep.Pack.Batches {
		require.FileExists(t, filepath.Join(stateDir, meta.File))
	}

	var foundTruncation bool
	firstInvalidOrdinal := -1
	for _, rec := range records {
		codes := recordCodes(rec)
		if codes[CodeObjectTruncated] || codes[CodeInflate] || codes[CodeSizeMismatch] {
			foundTruncation = true
			require.Equal(t, StatusInvalid, rec.Status)
			if firstInvalidOrdinal < 0 {
				firstInvalidOrdinal = rec.Ordinal
			}
		}
	}
	require.True(t, foundTruncation, "expected a truncation/inflate finding")
	require.GreaterOrEqual(t, firstInvalidOrdinal, 0)

	// The intact prefix (first batch) is entirely valid.
	for _, rec := range records[:8] {
		require.Equal(t, StatusOK, rec.Status, "early record %d should be intact: %+v", rec.Ordinal, rec.Issues)
	}

	// The pack-level checksum/trailer damage is also reported.
	packCodes := map[string]bool{}
	for _, is := range rep.Pack.Issues {
		packCodes[is.Code] = true
	}
	require.True(t, packCodes[CodePackTooShort] || packCodes[CodePackChecksum],
		"expected pack truncation/checksum issue, got %+v", rep.Pack.Issues)
}

func TestCorruptWrongObjectIDRejected(t *testing.T) {
	t.Parallel()
	specs := plainPackSpecs(30, 2)
	bp := buildPack(t, specs, 20)
	// Rewrite one idx name with a wrong ID while keeping the idx self-check
	// valid: the defect is the object identity, not the index checksum.
	bp.rewriteIdxNames(t, func(names []byte, _ int) {
		names[5] ^= 0xff
	})

	rep, records, _ := auditWithRecords(t, bp.packPath, WithBatchSize(10))
	require.True(t, rep.Pack.PackChecksum.OK)
	require.True(t, *rep.Pack.IndexChecksumOK)

	var mismatched []*ObjectRecord
	for _, rec := range records {
		if rec.OIDMatch != nil && !*rec.OIDMatch {
			mismatched = append(mismatched, rec)
			require.Equal(t, StatusInvalid, rec.Status)
			require.True(t, recordCodes(rec)[CodeOIDMismatch])
		} else {
			require.Equal(t, StatusOK, rec.Status, "unexpected issue on valid record: %+v", rec.Issues)
		}
	}
	require.Len(t, mismatched, 1, "exactly one identity mismatch")
	require.NotEmpty(t, mismatched[0].ExpectedOID)
	require.NotEqual(t, mismatched[0].OID, mismatched[0].ExpectedOID)
	require.NotNil(t, rep.FirstError)
	require.Equal(t, CodeOIDMismatch, rep.FirstError.Code)
}

func TestCorruptIdxChecksumStaleReported(t *testing.T) {
	t.Parallel()
	specs := plainPackSpecs(20, 3)
	bp := buildPack(t, specs, 20)
	bp.corruptIdxChecksum(t)

	rep, _, _ := auditWithRecords(t, bp.packPath, WithBatchSize(10))
	require.False(t, *rep.Pack.IndexChecksumOK)
	codes := map[string]bool{}
	for _, is := range rep.Pack.Issues {
		codes[is.Code] = true
	}
	require.True(t, codes[CodeIndexChecksum], "expected index checksum issue: %+v", rep.Pack.Issues)
}

func TestCorruptDeltaCycleRejected(t *testing.T) {
	t.Parallel()
	oidA := make([]byte, 20)
	oidB := make([]byte, 20)
	for i := range oidA {
		oidA[i] = 0xa0 + byte(i%16)
		oidB[i] = 0xb0 + byte(i%16)
	}
	// Valid zlib delta instruction streams (insert-only) so inflation
	// succeeds; the cycle is detected while walking base links.
	deltaA := encodeInsertDelta(10, []byte("cycle-A-target"))
	deltaB := encodeInsertDelta(10, []byte("cycle-B-target"))
	specs := []entrySpec{
		{kind: "ref", objType: plumbing.BlobObject, payload: deltaA, baseOID: oidB, oid: oidA},
		{kind: "ref", objType: plumbing.BlobObject, payload: deltaB, baseOID: oidA, oid: oidB},
	}
	bp := buildPack(t, specs, 20)

	rep, records, _ := auditWithRecords(t, bp.packPath, WithBatchSize(4))
	require.True(t, rep.HasErrors())
	require.Len(t, records, 2)
	for _, rec := range records {
		require.Equal(t, StatusInvalid, rec.Status)
		require.True(t, recordCodes(rec)[CodeChainCycle], "record %d issues: %+v", rec.Ordinal, rec.Issues)
	}
	// The cycle closure location is present on at least one finding.
	var located bool
	for _, rec := range records {
		for _, is := range rec.Issues {
			if is.Code == CodeChainCycle && is.Offset > 0 {
				located = true
			}
		}
	}
	require.True(t, located)
}

func TestCorruptDeltaChainTooDeep(t *testing.T) {
	t.Parallel()
	const depth = 80
	root := make([]byte, 80)
	for i := range root {
		root[i] = byte(i)
	}
	specs := []entrySpec{{kind: "plain", objType: plumbing.BlobObject, payload: root}}
	prevLen := len(root)
	for d := 1; d <= depth; d++ {
		target := []byte(fmt.Sprintf("level-%03d-", d))
		for len(target) < 80 {
			target = append(target, byte('a'+d%26))
		}
		target = target[:80]
		delta := encodeInsertDelta(prevLen, target)
		oid := gitObjectHash(t, plumbing.BlobObject, target, 20)
		specs = append(specs, entrySpec{
			kind: "ofs", objType: plumbing.BlobObject, payload: delta,
			base: len(specs) - 1, oid: oid,
		})
		prevLen = len(target)
	}
	bp := buildPack(t, specs, 20)

	rep, records, _ := auditWithRecords(t, bp.packPath, WithBatchSize(32))
	require.Equal(t, depth+1, len(records))

	var tooDeepOrdinals []int
	for _, rec := range records {
		if recordCodes(rec)[CodeChainTooDeep] {
			tooDeepOrdinals = append(tooDeepOrdinals, rec.Ordinal)
			require.Equal(t, StatusInvalid, rec.Status)
		}
	}
	// Default bound is 64: chain levels 65..80 (ordinals 65..80 because the
	// root occupies ordinal 0) exceed it -> 16 rejected objects.
	require.Len(t, tooDeepOrdinals, depth-DefaultMaxDeltaDepth)
	require.Equal(t, DefaultMaxDeltaDepth+1, tooDeepOrdinals[0])

	// The first 64 delta levels resolve cleanly and match their idx IDs.
	for _, rec := range records[1 : DefaultMaxDeltaDepth+1] {
		require.Equal(t, StatusOK, rec.Status, "ordinal %d: %+v", rec.Ordinal, rec.Issues)
		require.True(t, *rec.OIDMatch)
	}
	require.Equal(t, DefaultMaxDeltaDepth, rep.Pack.ChainDepthMax) // max reported resolved depth among OK records
}

func TestDeltaDepthLimitOption(t *testing.T) {
	t.Parallel()
	specs := richSpecs(t) // contains a depth-4 OFS chain
	bp := buildPack(t, specs, 20)
	rep, records, _ := auditWithRecords(t, bp.packPath, WithMaxDeltaDepth(2), WithBatchSize(4))
	require.True(t, rep.HasErrors())
	var deep []int
	for _, rec := range records {
		if recordCodes(rec)[CodeChainTooDeep] {
			deep = append(deep, rec.Ordinal)
		}
	}
	require.NotEmpty(t, deep)
}

func TestDuplicateObjectsRejected(t *testing.T) {
	t.Parallel()
	specs := plainPackSpecs(20, 4)
	// Force two entries to carry identical content (and therefore OID).
	specs[10].payload = append([]byte(nil), specs[3].payload...)
	specs[10].oid = nil
	bp := buildPack(t, specs, 20)

	rep, records, _ := auditWithRecords(t, bp.packPath, WithBatchSize(8))
	require.Equal(t, 20, rep.Pack.ObjectCount)
	require.Equal(t, 19, rep.Pack.UniqueCount)

	var duplicates []*ObjectRecord
	for _, rec := range records {
		if recordCodes(rec)[CodeDuplicateObject] {
			duplicates = append(duplicates, rec)
			require.Equal(t, StatusInvalid, rec.Status)
		}
	}
	require.Len(t, duplicates, 1)
	require.Equal(t, 10, duplicates[0].Ordinal)
	require.Equal(t, StatusOK, records[3].Status, "first occurrence stays valid")
}

func TestPreCanceledContextKeepsNoBatch(t *testing.T) {
	t.Parallel()
	specs := plainPackSpecs(10, 5)
	bp := buildPack(t, specs, 20)
	stateDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Pack(ctx, bp.packPath, WithStateDir(stateDir), WithBatchSize(3))
	require.ErrorIs(t, err, context.Canceled)
	cp, cpErr := loadCheckpoint(stateDir)
	require.NoError(t, cpErr)
	require.Equal(t, RunCanceled, cp.Status)
	require.Empty(t, cp.Batches)
}
