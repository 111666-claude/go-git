package audit

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// gitVPRecord is one parsed line of `git verify-pack -v`.
type gitVPRecord struct {
	oid          string
	typ          string
	declaredSize int64
	compressed   int64
	offset       int64
	depth        int
	base         string
}

func gitAvailable(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available; skipping reference comparison")
	}
}

// runGitVerifyPack runs `git verify-pack -v` and indexes records by offset.
func runGitVerifyPack(t *testing.T, idxPath string) map[int64]gitVPRecord {
	t.Helper()
	cmd := exec.Command("git", "verify-pack", "-v", idxPath)
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "git verify-pack failed: %s", out)

	recs := map[int64]gitVPRecord{}
	for line := range strings.SplitSeq(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 && len(f) != 7 {
			continue
		}
		if len(f[0]) != 40 && len(f[0]) != 64 || !isHexString(f[0]) {
			continue
		}
		var r gitVPRecord
		r.oid = f[0]
		r.typ = f[1]
		r.declaredSize = atoi64(t, f[2])
		r.compressed = atoi64(t, f[3])
		r.offset = atoi64(t, f[4])
		if len(f) == 7 {
			r.depth = int(atoi64(t, f[5]))
			r.base = f[6]
		}
		recs[r.offset] = r
	}
	return recs
}

func atoi64(t *testing.T, s string) int64 {
	t.Helper()
	var n int64
	for _, c := range s {
		require.GreaterOrEqual(t, c, '0')
		require.LessOrEqual(t, c, '9')
		n = n*10 + int64(c-'0')
	}
	return n
}

func isHexString(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// assertRecordsMatchGit compares collected audit records with the reference
// `git verify-pack -v` output field by field.
func assertRecordsMatchGit(t *testing.T, records []*ObjectRecord, gitRecs map[int64]gitVPRecord) {
	t.Helper()
	require.Len(t, records, len(gitRecs), "record count must match git")
	for _, rec := range records {
		g, ok := gitRecs[rec.Offset]
		require.Truef(t, ok, "no git record at offset %d (ordinal %d)", rec.Offset, rec.Ordinal)
		require.Equalf(t, g.oid, rec.OID, "oid at offset %d", rec.Offset)
		require.Equalf(t, g.typ, rec.Type, "resolved type at offset %d", rec.Offset)
		require.Equalf(t, g.declaredSize, rec.DeclaredSize, "declared size at offset %d", rec.Offset)
		require.Equalf(t, g.compressed, rec.CompressedSize, "compressed span at offset %d", rec.Offset)
		require.Equalf(t, g.depth, rec.ChainDepth, "chain depth at offset %d", rec.Offset)
		if g.base != "" {
			require.Equalf(t, g.base, rec.BaseOID, "base oid at offset %d", rec.Offset)
		}
		require.Equalf(t, StatusOK, rec.Status, "record at offset %d should be valid: %+v", rec.Offset, rec.Issues)
	}
}
