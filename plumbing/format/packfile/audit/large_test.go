package audit

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestAuditLargePackBudget exercises the 1 GiB / 20 s acceptance against a
// pack produced by `cmd/auditgen` and pointed to by AUDIT_LARGE_PACK_PATH.
// It is skipped during the normal `go test ./...` run because generating or
// locating a multi-gigabyte fixture is not part of the hermetic suite.
func TestAuditLargePackBudget(t *testing.T) {
	t.Parallel()
	packPath := os.Getenv("AUDIT_LARGE_PACK_PATH")
	if packPath == "" {
		t.Skip("set AUDIT_LARGE_PACK_PATH to run the 1 GiB budget test")
	}
	fi, err := os.Stat(packPath)
	require.NoError(t, err)
	if fi.Size() < 1<<30 {
		t.Skipf("pack %s is only %d bytes; need >= 1 GiB", packPath, fi.Size())
	}

	stateDir := t.TempDir()
	start := time.Now()
	rep, err := Pack(context.Background(), packPath,
		WithStateDir(stateDir),
		WithBatchSize(1024),
	)
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.NotNil(t, rep.Pack)

	var rusage syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &rusage)
	t.Logf("audited %d-byte pack in %s: objects=%d invalid=%d errors=%d batches=%d",
		fi.Size(), elapsed, rep.Pack.ObjectCount, rep.Pack.InvalidCount,
		rep.Pack.ErrorCount, len(rep.Pack.Batches))
	t.Logf("process peak RSS = %d KiB (%.1f MiB)", rusage.Maxrss, float64(rusage.Maxrss)/1024)

	require.Less(t, elapsed, 20*time.Second, "1 GiB audit must finish within 20 s")
	// Generous regression ceiling for the in-test binary (which links the
	// full test dependency set). The CLI evidence run measures the auditor
	// process against the 128 MiB extra-memory budget directly.
	require.Less(t, rusage.Maxrss, int64(256*1024))
}

// BenchmarkPackStreaming measures the streaming audit on a few
// thousand small objects. Run with:
//
//	go test ./plumbing/format/packfile/audit/ -bench BenchmarkPackStreaming -benchmem
func BenchmarkPackStreaming(b *testing.B) {
	specs := plainPackSpecs(2000, 1)
	bp := buildPack(b, specs, 20)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		stateDir := b.TempDir()
		rep, err := Pack(context.Background(), bp.packPath,
			WithStateDir(stateDir), WithBatchSize(256),
		)
		require.NoError(b, err)
		if !rep.OK() {
			b.Fatalf("audit reported errors: %+v", rep.Pack.FirstIssue)
		}
	}
}
