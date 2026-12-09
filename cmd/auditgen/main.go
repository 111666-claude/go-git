// Command auditgen generates a deterministic, valid Git packfile (plus idx v2)
// of approximately the requested size for auditing performance and memory
// measurements of git-object-audit. It is a test/benchmark helper, not part
// of the audit library API.
//
//	go run ./cmd/auditgen -out /tmp/audit-lab/1g.pack -bytes 1073741824
//
// The generated pack mixes incompressible blobs with insert-only OFS delta
// chains (every 17th object), so the audit exercises inflation, hashing and
// chain resolution at scale.
package main

import (
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
)

type genEntry struct {
	oid    [20]byte
	offset int64
	crc    uint32
}

// countWriter counts bytes written to the underlying writer.
type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func main() {
	out := flag.String("out", "/tmp/audit-pack.pack", "output pack path (idx written next to it)")
	wantBytes := flag.Int64("bytes", 1<<30, "approximate target pack size in bytes")
	seed := flag.Uint64("seed", 699, "PRNG seed")
	minKB := flag.Int("min-kb", 64, "minimum object content size in KiB")
	maxKB := flag.Int("max-kb", 448, "maximum object content size in KiB")
	flag.Parse()

	if err := run(*out, *wantBytes, *seed, *minKB, *maxKB); err != nil {
		fmt.Fprintf(os.Stderr, "auditgen: %v\n", err)
		os.Exit(1)
	}
}

func run(outPath string, wantBytes int64, seed uint64, minKB, maxKB int) error {
	if minKB <= 0 {
		minKB = 1
	}
	if maxKB < minKB {
		maxKB = minKB
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	cw := &countWriter{w: f}
	// packSink fans every pack byte (header + entries) to the file. Per-entry
	// CRCs are computed by an additional tee; the whole-pack checksum is
	// computed once after the header object count is patched in.
	packSink := io.MultiWriter(cw)

	// Header: PACK + version 2 + object count placeholder patched at the end.
	header := []byte{'P', 'A', 'C', 'K', 0, 0, 0, 2, 0, 0, 0, 0}
	if _, err := packSink.Write(header); err != nil {
		return err
	}

	rng := newXorShift(seed)
	var entries []genEntry
	var prevContent []byte
	objIndex := 0

	for cw.n < wantBytes-64 {
		objIndex++
		span := maxKB - minKB + 1
		size := minKB<<10 + int(rng.next()%uint64(span))<<10 // aligned KiB sizes
		content := make([]byte, size)
		rng.fill(content)

		isDelta := objIndex%17 == 0 && prevContent != nil
		var payload []byte
		var typeByte byte
		if isDelta {
			payload = encodeInsertDelta(len(prevContent), content)
			typeByte = 6 // OFS delta
		} else {
			payload = content
			typeByte = 3 // blob
		}

		offset := cw.n
		entryCRC := crc32.NewIEEE()
		entrySink := io.MultiWriter(cw, entryCRC)

		if _, err := entrySink.Write(encodeHeader(typeByte, uint64(len(payload)))); err != nil {
			return err
		}
		if isDelta {
			dist := offset - entries[len(entries)-1].offset
			if _, err := entrySink.Write(encodeOFSDistance(dist)); err != nil {
				return err
			}
		}

		zw := zlib.NewWriter(entrySink)
		if _, err := zw.Write(payload); err != nil {
			return err
		}
		if err := zw.Close(); err != nil {
			return err
		}

		oid := gitBlobOID(content)
		entries = append(entries, genEntry{oid: oid, offset: offset, crc: entryCRC.Sum32()})
		prevContent = content

		if objIndex%200 == 0 {
			fmt.Fprintf(os.Stderr, "generated %d objects, pack %d MiB\n", objIndex, cw.n>>20)
		}
	}

	// Patch the object count in the header before computing the pack
	// checksum: the checksum covers the final header bytes.
	var countBytes [4]byte
	binary.BigEndian.PutUint32(countBytes[:], uint32(len(entries)))
	if _, err := f.WriteAt(countBytes[:], 8); err != nil {
		return err
	}

	// Whole-pack checksum over every byte written so far (header + entries).
	packHash := sha1.New()
	if _, err := io.Copy(packHash, io.NewSectionReader(f, 0, cw.n)); err != nil {
		return err
	}
	packChecksum := packHash.Sum(nil)
	if _, err := f.Write(packChecksum); err != nil {
		return err
	}

	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	idxPath := stringsTrimSuffix(outPath, ".pack") + ".idx"
	if err := writeIdx(idxPath, entries, packChecksum); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d bytes, %d objects)\n", outPath, cw.n, len(entries))
	fmt.Printf("wrote %s\n", idxPath)
	return nil
}

func writeIdx(path string, entries []genEntry, packChecksum []byte) error {
	order := make([]int, len(entries))
	for i := range order {
		order[i] = i
	}
	// Sort by OID bytes (insertion sort is fine for a few thousand).
	for i := 1; i < len(order); i++ {
		for j := i; j > 0 && oidLess(entries[order[j]], entries[order[j-1]]); j-- {
			order[j], order[j-1] = order[j-1], order[j]
		}
	}

	var idx []byte
	idx = append(idx, 0xff, 't', 'O', 'c')
	idx = appendU32(idx, 2)
	fanout := make([]uint32, 256)
	for _, ei := range order {
		fanout[entries[ei].oid[0]]++
	}
	var cum uint32
	for i := range 256 {
		cum += fanout[i]
		idx = appendU32(idx, cum)
	}
	for _, ei := range order {
		idx = append(idx, entries[ei].oid[:]...)
	}
	for _, ei := range order {
		idx = appendU32(idx, entries[ei].crc)
	}
	for _, ei := range order {
		idx = appendU32(idx, uint32(entries[ei].offset))
	}
	idx = append(idx, packChecksum...)

	h := sha1.Sum(idx)
	idx = append(idx, h[:]...)
	return os.WriteFile(path, idx, 0o644)
}

func oidLess(a, b genEntry) bool {
	for i := range 20 {
		if a.oid[i] != b.oid[i] {
			return a.oid[i] < b.oid[i]
		}
	}
	return false
}

func appendU32(b []byte, v uint32) []byte {
	var x [4]byte
	binary.BigEndian.PutUint32(x[:], v)
	return append(b, x[:]...)
}

func gitBlobOID(content []byte) [20]byte {
	h := sha1.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(content))
	h.Write(content)
	var out [20]byte
	copy(out[:], h.Sum(nil))
	return out
}

func encodeHeader(typ byte, size uint64) []byte {
	out := []byte{(typ << 4) | byte(size&0x0f)}
	if size >= 15 {
		out[0] |= 0x80
		size >>= 4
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
	}
	return out
}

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

func encodeInsertDelta(srcSize int, target []byte) []byte {
	var d []byte
	d = appendLEB(d, uint64(srcSize))
	d = appendLEB(d, uint64(len(target)))
	for len(target) > 0 {
		chunk := target
		if len(chunk) > 127 {
			chunk = chunk[:127]
		}
		d = append(d, byte(len(chunk)))
		d = append(d, chunk...)
		target = target[len(chunk):]
	}
	return d
}

func appendLEB(out []byte, v uint64) []byte {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func stringsTrimSuffix(s, suffix string) string {
	if len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix {
		return s[:len(s)-len(suffix)]
	}
	return s
}

type xorShift struct{ state uint64 }

func newXorShift(seed uint64) *xorShift {
	if seed == 0 {
		seed = 1
	}
	return &xorShift{state: seed}
}

func (x *xorShift) next() uint64 {
	x.state ^= x.state << 13
	x.state ^= x.state >> 7
	x.state ^= x.state << 17
	return x.state
}

func (x *xorShift) fill(b []byte) {
	for i := 0; i < len(b); i += 8 {
		v := x.next()
		for j := 0; j < 8 && i+j < len(b); j++ {
			b[i+j] = byte(v >> (uint(j) * 8))
		}
	}
}
