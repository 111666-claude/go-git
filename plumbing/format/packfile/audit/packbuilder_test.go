package audit

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto"
	"encoding/binary"
	"hash"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/go-git/go-git/v6/plumbing"
	githash "github.com/go-git/go-git/v6/plumbing/hash"
)

// entrySpec describes one pack entry to build.
type entrySpec struct {
	// kind is "plain" (a full object), "ofs" (ofs-delta) or "ref"
	// (ref-delta).
	kind string
	// objType is the canonical type of a plain object and the root type of
	// a delta chain.
	objType plumbing.ObjectType
	// payload is the inflated entry payload: the object content for plain
	// entries, the delta instruction stream for delta entries.
	payload []byte
	// base is the ordinal of the immediate base entry for delta entries.
	base int
	// baseOID overrides the REF base hash (used to craft cycles that do not
	// correspond to real resolvable chains).
	baseOID []byte
	// oid overrides the ID written to the idx for this entry. Defaults to
	// the canonical object hash of (objType, payload) for plain entries and
	// must be supplied for delta entries.
	oid []byte
}

// builtPack is a constructed pack plus its idx and per-entry metadata.
type builtPack struct {
	dir      string
	packPath string
	idxPath  string
	entries  []*builtEntry
	hashSize int
}

type builtEntry struct {
	ordinal int
	offset  int64
	oid     []byte
	crc     uint32
}

// buildPack writes a deterministic packfile and a valid idx v2 into a fresh
// temp directory. The returned entries are in pack (offset) order.
func buildPack(tb testing.TB, specs []entrySpec, hashSize int) *builtPack {
	tb.Helper()
	t := tb
	if hashSize == 0 {
		hashSize = 20
	}
	dir := tb.TempDir()
	bp := &builtPack{dir: dir, hashSize: hashSize}
	bp.packPath = filepath.Join(dir, "pack-test.pack")
	bp.idxPath = filepath.Join(dir, "pack-test.idx")

	var pack bytes.Buffer
	// Pack header.
	pack.WriteString("PACK")
	_ = binary.Write(&pack, binary.BigEndian, uint32(2))
	_ = binary.Write(&pack, binary.BigEndian, uint32(len(specs)))

	oids := make([][]byte, len(specs))
	offsets := make([]int64, len(specs))
	crcs := make([]uint32, len(specs))

	for i, spec := range specs {
		offsets[i] = int64(pack.Len())
		pack.Write(encodePackHeaderBytes(specHeaderType(spec), uint64(len(spec.payload))))

		switch spec.kind {
		case "ofs":
			require.GreaterOrEqual(t, spec.base, 0)
			require.Less(t, spec.base, i, "OFS base must precede the delta entry")
			dist := offsets[i] - offsets[spec.base]
			pack.Write(encodeOFSDistance(dist))
		case "ref":
			baseID := spec.baseOID
			if baseID == nil {
				require.GreaterOrEqual(t, spec.base, 0)
				baseID = oids[spec.base]
			}
			require.Len(t, baseID, hashSize)
			pack.Write(baseID)
		}

		var zb bytes.Buffer
		zw := zlib.NewWriter(&zb)
		_, err := zw.Write(spec.payload)
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		pack.Write(zb.Bytes())

		// CRC32 covers the raw entry bytes written so far for this entry:
		// compute over the slice from its offset to current end.
		raw := pack.Bytes()[offsets[i]:]
		crcs[i] = crc32.ChecksumIEEE(raw)

		switch {
		case spec.oid != nil:
			oids[i] = append([]byte(nil), spec.oid...)
		case spec.kind == "plain":
			oids[i] = gitObjectHash(t, spec.objType, spec.payload, hashSize)
		default:
			t.Fatalf("delta entry %d requires an explicit oid", i)
		}
		require.Len(t, oids[i], hashSize)
		bp.entries = append(bp.entries, &builtEntry{ordinal: i, offset: offsets[i], oid: oids[i], crc: crcs[i]})
	}

	// Pack trailer checksum over all pack bytes so far.
	packHash := newTestHasher(hashSize)
	packHash.Write(pack.Bytes())
	packChecksum := packHash.Sum(nil)
	pack.Write(packChecksum)

	require.NoError(t, os.WriteFile(bp.packPath, pack.Bytes(), 0o644))

	idxBytes := buildIdxV2(oids, offsets, crcs, packChecksum, hashSize)
	require.NoError(t, os.WriteFile(bp.idxPath, idxBytes, 0o644))
	return bp
}

// writeIdxCopy writes a modified idx with the same layout but arbitrary name
// bytes and a recomputed idx checksum. Used for wrong-ID fixtures.
func (bp *builtPack) rewriteIdxNames(t *testing.T, mutate func(names []byte, hashSize int)) {
	t.Helper()
	data, err := os.ReadFile(bp.idxPath)
	require.NoError(t, err)
	// Layout: 8 header + 1024 fanout + N*hashSize names.
	n := len(bp.entries)
	nameStart := 8 + 256*4
	names := append([]byte(nil), data[nameStart:nameStart+n*bp.hashSize]...)
	mutate(names, bp.hashSize)
	copy(data[nameStart:nameStart+n*bp.hashSize], names)
	// Recompute the idx trailer checksum over everything except the final
	// hashSize bytes (the idx checksum itself).
	h := newTestHasher(bp.hashSize)
	h.Write(data[:len(data)-bp.hashSize])
	copy(data[len(data)-bp.hashSize:], h.Sum(nil))
	require.NoError(t, os.WriteFile(bp.idxPath, data, 0o644))
}

// corruptIdxChecksum flips a name byte without fixing the idx trailer, so the
// idx self-check fails.
func (bp *builtPack) corruptIdxChecksum(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(bp.idxPath)
	require.NoError(t, err)
	data[8+256*4+3] ^= 0xff
	require.NoError(t, os.WriteFile(bp.idxPath, data, 0o644))
}

// truncatePack cuts the pack file to frac of its current size.
func (bp *builtPack) truncatePack(t *testing.T, frac float64) {
	t.Helper()
	fi, err := os.Stat(bp.packPath)
	require.NoError(t, err)
	newSize := int64(float64(fi.Size()) * frac)
	require.NoError(t, os.Truncate(bp.packPath, newSize))
}

// gitObjectHash computes the canonical Git object ID.
func gitObjectHash(tb testing.TB, typ plumbing.ObjectType, content []byte, hashSize int) []byte {
	tb.Helper()
	h := newTestHasher(hashSize)
	_, _ = h.Write([]byte(typ.String()))
	_, _ = h.Write([]byte(" "))
	_, _ = h.Write([]byte(itoa(len(content))))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(content)
	return h.Sum(nil)
}

func newTestHasher(hashSize int) hash.Hash {
	if hashSize == 32 {
		return githash.New(crypto.SHA256)
	}
	return githash.New(crypto.SHA1)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func specHeaderType(s entrySpec) byte {
	switch s.kind {
	case "ofs":
		return byte(plumbing.OFSDeltaObject)
	case "ref":
		return byte(plumbing.REFDeltaObject)
	default:
		return byte(s.objType)
	}
}

// encodeSizeVarintTail returns the continuation bytes for a size whose low 4
// bits were already placed in the first header byte.
func encodeSizeVarintTail(size uint64) []byte {
	size >>= 4
	var out []byte
	for {
		b := byte(size & 0x7f)
		size >>= 7
		if size > 0 {
			out = append(out, b|0x80)
		} else {
			out = append(out, b)
			break
		}
	}
	return out
}

// encodePackHeaderBytes encodes the full object header (type + size).
func encodePackHeaderBytes(typ byte, size uint64) []byte {
	out := []byte{(typ << 4) | byte(size&0x0f)}
	if size >= 15 {
		out[0] |= 0x80
		out = append(out, encodeSizeVarintTail(size)...)
	}
	return out
}

// encodeOFSDistance encodes the positive distance from a delta entry to its
// base using Git's OFS variable-width encoding.
func encodeOFSDistance(distance int64) []byte {
	v := distance
	out := []byte{byte(v & 0x7f)}
	v >>= 7
	for v > 0 {
		v--
		out = append([]byte{byte(v&0x7f) | 0x80}, out...)
		v >>= 7
	}
	return out
}

// encodeInsertDelta builds a delta instruction stream that reproduces target
// from any base using only literal insert operations.
func encodeInsertDelta(srcSize int, target []byte) []byte {
	var d []byte
	d = appendLEB128(d, uint64(srcSize))
	d = appendLEB128(d, uint64(len(target)))
	for len(target) > 0 {
		chunk := target
		if len(chunk) > 127 {
			chunk = chunk[:127]
		}
		d = append(d, byte(len(chunk))) // insert opcode: length in 1..127
		d = append(d, chunk...)
		target = target[len(chunk):]
	}
	return d
}

func appendLEB128(out []byte, v uint64) []byte {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

// buildIdxV2 encodes an idx v2 file with entries sorted by ID.
func buildIdxV2(oids [][]byte, offsets []int64, crcs []uint32, packChecksum []byte, hashSize int) []byte {
	n := len(oids)
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool {
		return bytes.Compare(oids[order[i]], oids[order[j]]) < 0
	})

	var idx bytes.Buffer
	idx.Write([]byte{0xff, 't', 'O', 'c'})
	_ = binary.Write(&idx, binary.BigEndian, uint32(2))

	// Fanout: cumulative count of names with first byte <= bucket.
	fanout := make([]uint32, 256)
	for _, oi := range order {
		fanout[oids[oi][0]]++
	}
	cum := uint32(0)
	for i := range 256 {
		cum += fanout[i]
		fanout[i] = cum
	}
	for _, v := range fanout {
		_ = binary.Write(&idx, binary.BigEndian, v)
	}

	for _, oi := range order {
		idx.Write(oids[oi])
	}
	for _, oi := range order {
		_ = binary.Write(&idx, binary.BigEndian, crcs[oi])
	}
	for _, oi := range order {
		_ = binary.Write(&idx, binary.BigEndian, uint32(offsets[oi])) // all offsets < 2 GiB in tests
	}
	idx.Write(packChecksum)

	idxHash := newTestHasher(hashSize)
	idxHash.Write(idx.Bytes())
	idx.Write(idxHash.Sum(nil))
	return idx.Bytes()
}

// auditWithRecords runs Pack with a collecting handler and a fresh state
// directory under t.TempDir, returning the report and all records in batch
// order.
func auditWithRecords(t *testing.T, packPath string, opts ...Option) (*Report, []*ObjectRecord, string) {
	t.Helper()
	stateDir := t.TempDir()
	var collected []*ObjectRecord
	opts = append(opts,
		WithStateDir(stateDir),
		WithBatchHandler(func(b Batch) error {
			collected = append(collected, b.Records...)
			return nil
		}),
	)
	rep, err := Pack(context.Background(), packPath, opts...)
	require.NoError(t, err)
	return rep, collected, stateDir
}
