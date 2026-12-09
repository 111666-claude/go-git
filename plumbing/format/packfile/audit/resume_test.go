package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCancelRetainsBatchesAndResumeCompletes is the core resumability
// acceptance: cancel after the third committed batch, verify the checkpoint
// and batch files survive, resume with the same geometry, and compare every
// batch file byte-for-byte against an uninterrupted run.
func TestCancelRetainsBatchesAndResumeCompletes(t *testing.T) {
	t.Parallel()
	specs := plainPackSpecs(60, 7)
	bp := buildPack(t, specs, 20)
	const batchSize = 7

	stateDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	batchesBeforeCancel := 0
	var canceledRecords []*ObjectRecord
	_, err := Pack(ctx, bp.packPath,
		WithStateDir(stateDir),
		WithBatchSize(batchSize),
		WithBatchHandler(func(b Batch) error {
			batchesBeforeCancel++
			canceledRecords = append(canceledRecords, b.Records...)
			if batchesBeforeCancel == 3 {
				cancel()
			}
			return nil
		}),
	)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 3, batchesBeforeCancel)
	require.Len(t, canceledRecords, 21)

	cp, err := loadCheckpoint(stateDir)
	require.NoError(t, err)
	require.Equal(t, RunCanceled, cp.Status)
	require.Equal(t, 3, len(cp.Batches))
	require.Equal(t, 21, cp.NextOrdinal)
	require.Equal(t, batchSize, cp.BatchSize)
	for _, meta := range cp.Batches {
		require.FileExists(t, filepath.Join(stateDir, meta.File))
		require.NoError(t, (&batchStore{dir: stateDir, batchesDir: filepath.Join(stateDir, batchesDirName)}).verifyBatch(meta))
	}

	// Resume through the public Resume entry point with a collecting handler.
	var resumedRecords []*ObjectRecord
	rep, err := Resume(context.Background(), stateDir,
		WithBatchHandler(func(b Batch) error {
			resumedRecords = append(resumedRecords, b.Records...)
			return nil
		}),
	)
	require.NoError(t, err)
	require.True(t, rep.Completed)
	require.False(t, rep.Canceled)
	require.True(t, rep.Resumed)
	require.Equal(t, 60, rep.Pack.ObjectCount)
	require.Equal(t, 60, rep.Pack.ValidCount)
	require.True(t, rep.OK())
	require.Len(t, rep.Pack.Batches, 9) // ceil(60/7)

	all, err := ReadRecords(stateDir)
	require.NoError(t, err)
	require.Len(t, all, 60)
	for i, rec := range all {
		require.Equal(t, i, rec.Ordinal)
		require.Equal(t, StatusOK, rec.Status)
		require.True(t, *rec.OIDMatch)
	}

	// Uninterrupted reference run in a separate state directory, driven
	// directly so the explicit state directory is authoritative.
	oneShotDir := t.TempDir()
	var oneShotRecords []*ObjectRecord
	oneShot, err := Pack(context.Background(), bp.packPath,
		WithStateDir(oneShotDir), WithBatchSize(batchSize),
		WithBatchHandler(func(b Batch) error {
			oneShotRecords = append(oneShotRecords, b.Records...)
			return nil
		}),
	)
	require.NoError(t, err)
	require.True(t, oneShot.OK())
	require.Len(t, oneShotRecords, 60)

	// Every batch file is byte-identical between the cancel/resume run and
	// the one-shot run: batch results are stable across interruption.
	for i := 0; i < len(oneShot.Pack.Batches); i++ {
		refMeta := oneShot.Pack.Batches[i]
		resumedMeta := rep.Pack.Batches[i]
		require.Equal(t, refMeta.Index, resumedMeta.Index)
		require.Equal(t, refMeta.StartOrdinal, resumedMeta.StartOrdinal)
		require.Equal(t, refMeta.EndOrdinal, resumedMeta.EndOrdinal)
		require.Equal(t, refMeta.SHA256, resumedMeta.SHA256,
			"batch %d content differs after resume", i)
		b1, err := os.ReadFile(filepath.Join(stateDir, resumedMeta.File))
		require.NoError(t, err)
		b2, err := os.ReadFile(filepath.Join(oneShotDir, refMeta.File))
		require.NoError(t, err)
		require.Equal(t, b2, b1)
	}
}

// TestResumeCompletedIsIdempotent: re-running against a completed checkpoint
// returns the persisted report without re-auditing and leaves batches intact.
func TestResumeCompletedIsIdempotent(t *testing.T) {
	t.Parallel()
	specs := plainPackSpecs(12, 8)
	bp := buildPack(t, specs, 20)
	stateDir := t.TempDir()
	rep1, err := Pack(context.Background(), bp.packPath, WithStateDir(stateDir), WithBatchSize(5))
	require.NoError(t, err)
	require.True(t, rep1.Completed)

	before := hashDirBatches(t, stateDir)
	rep2, err := Pack(context.Background(), bp.packPath, WithStateDir(stateDir), WithBatchSize(5))
	require.NoError(t, err)
	require.True(t, rep2.Completed)
	require.Equal(t, rep1.Pack.ObjectCount, rep2.Pack.ObjectCount)
	after := hashDirBatches(t, stateDir)
	require.Equal(t, before, after)

	loaded, err := LoadReport(stateDir)
	require.NoError(t, err)
	require.Equal(t, rep1.Pack.ObjectCount, loaded.Pack.ObjectCount)
}

// TestCheckpointMismatchRejected ensures a checkpoint cannot be resumed
// against a different pack or incompatible geometry.
func TestCheckpointMismatchRejected(t *testing.T) {
	t.Parallel()
	bpA := buildPack(t, plainPackSpecs(10, 9), 20)
	bpB := buildPack(t, plainPackSpecs(10, 10), 20)
	stateDir := t.TempDir()
	_, err := Pack(context.Background(), bpA.packPath, WithStateDir(stateDir), WithBatchSize(4))
	require.NoError(t, err)

	_, err = Pack(context.Background(), bpB.packPath, WithStateDir(stateDir), WithBatchSize(4))
	require.ErrorIs(t, err, ErrCheckpointMismatch)

	_, err = Pack(context.Background(), bpA.packPath, WithStateDir(stateDir), WithBatchSize(3))
	require.ErrorIs(t, err, ErrCheckpointMismatch)
}

// TestCancelHandlerErrorKeepsBatch: a handler error stops the run but the
// batch it received is already committed.
func TestBatchHandlerErrorKeepsCommittedBatch(t *testing.T) {
	t.Parallel()
	specs := plainPackSpecs(20, 11)
	bp := buildPack(t, specs, 20)
	stateDir := t.TempDir()
	handlerErr := errors.New("handler stop")
	_, err := Pack(context.Background(), bp.packPath,
		WithStateDir(stateDir), WithBatchSize(5),
		WithBatchHandler(func(Batch) error { return handlerErr }),
	)
	require.ErrorIs(t, err, handlerErr)
	cp, err := loadCheckpoint(stateDir)
	require.NoError(t, err)
	require.Equal(t, RunFailed, cp.Status)
	require.Len(t, cp.Batches, 1)
	require.FileExists(t, filepath.Join(stateDir, cp.Batches[0].File))
}

func hashDirBatches(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	files, err := os.ReadDir(filepath.Join(dir, batchesDirName))
	require.NoError(t, err)
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(dir, batchesDirName, f.Name()))
		require.NoError(t, err)
		sum := sha256.Sum256(data)
		out[f.Name()] = hex.EncodeToString(sum[:])
	}
	return out
}
