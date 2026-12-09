package audit

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/go-git/go-git/v6/plumbing"
	configfmt "github.com/go-git/go-git/v6/plumbing/format/config"
	"github.com/go-git/go-git/v6/plumbing/format/idxfile"
	packutil "github.com/go-git/go-git/v6/plumbing/format/packfile/util"
	githash "github.com/go-git/go-git/v6/plumbing/hash"
)

const packSignature = "PACK"

// plan is the compact, memory-bounded view of an idx: columns in idx name
// (hash-sorted) order plus an offset-order permutation. For N entries and a
// 20-byte ID it uses roughly 44*N bytes instead of the pointer-heavy
// []*idxfile.Entry iteration.
type plan struct {
	idSize int
	format string

	// names holds N*idSize expected object IDs in idx (hash) order.
	names []byte
	// hashOff holds the pack offset of each hash-order entry.
	hashOff []int64
	// hashCRC holds the idx CRC32 of each hash-order entry.
	hashCRC []uint32

	// offOrder[p] is the hash-order index of the p-th entry when sorted by
	// pack offset. Ordinal p is this position; it matches pack entry order
	// and `git verify-pack -v` line order.
	offOrder []int32

	// packChecksum is the pack trailer checksum embedded in the idx.
	packChecksum []byte

	idxChecksumOK bool
	// idxErr is the decoder error when the idx self-check failed but entries
	// were still recovered.
	idxErr error
}

// count returns the number of index entries.
func (p *plan) count() int { return len(p.hashOff) }

// offsetAtOrdinal returns the pack offset of ordinal p (offset order).
func (p *plan) offsetAtOrdinal(ordinal int) int64 {
	return p.hashOff[p.offOrder[ordinal]]
}

// hashAtOrdinal returns the expected ID bytes of ordinal p.
func (p *plan) hashAtOrdinal(ordinal int) []byte {
	hi := int(p.offOrder[ordinal])
	return p.names[hi*p.idSize : (hi+1)*p.idSize]
}

// crcAtOrdinal returns the expected CRC32 of ordinal p.
func (p *plan) crcAtOrdinal(ordinal int) uint32 {
	return p.hashCRC[p.offOrder[ordinal]]
}

// ordinalByOffset returns the offset-order ordinal for a pack offset, or -1
// when the offset is not an index entry.
func (p *plan) ordinalByOffset(off int64) int {
	idx := sort.Search(len(p.offOrder), func(i int) bool {
		return p.hashOff[p.offOrder[i]] >= off
	})
	if idx < len(p.offOrder) && p.hashOff[p.offOrder[idx]] == off {
		return idx
	}
	return -1
}

// hashOrdinalByHash returns the hash-order position of an ID, or -1.
func (p *plan) hashOrdinalByHash(h []byte) int {
	if len(h) != p.idSize {
		return -1
	}
	pos := sort.Search(len(p.hashOff), func(i int) bool {
		return bytes.Compare(p.names[i*p.idSize:(i+1)*p.idSize], h) >= 0
	})
	if pos < len(p.hashOff) && bytes.Equal(p.names[pos*p.idSize:(pos+1)*p.idSize], h) {
		return pos
	}
	return -1
}

// offsetByHash resolves a base ID to its pack offset via the idx.
func (p *plan) offsetByHash(h []byte) (int64, bool) {
	hi := p.hashOrdinalByHash(h)
	if hi < 0 {
		return 0, false
	}
	return p.hashOff[hi], true
}

// loadPlan reads and decodes the idx at idxPath. When forcedFormat is empty
// the hash format is auto-detected by trying SHA-1 then SHA-256. A checksum
// failure does not prevent plan recovery: the caller records an index issue
// and still cross-checks every object.
func loadPlan(idxPath, forcedFormat string) (*plan, *Issue) {
	candidates := []struct {
		format string
		idSize int
		algo   crypto.Hash
	}{
		{string(configfmt.SHA1), 20, crypto.SHA1},
		{string(configfmt.SHA256), 32, crypto.SHA256},
	}
	if forcedFormat != "" {
		for i := range candidates {
			if candidates[i].format == forcedFormat {
				candidates = candidates[i : i+1]
				break
			}
		}
	}

	var lastErr error
	for _, cand := range candidates {
		f, err := os.Open(idxPath)
		if err != nil {
			return nil, &Issue{
				Code:     CodeIndexMalformed,
				Severity: SeverityError,
				Message:  fmt.Sprintf("cannot open index %q: %v", idxPath, err),
				Path:     idxPath,
				Offset:   -1,
			}
		}

		mem := idxfile.NewMemoryIndex(cand.idSize)
		dec := idxfile.NewDecoder(f, githash.New(cand.algo))
		decodeErr := dec.Decode(mem)
		_ = f.Close()

		n, _ := mem.Count()
		if n <= 0 && decodeErr != nil {
			lastErr = decodeErr
			continue
		}

		p, buildErr := buildPlan(mem, cand.format, cand.idSize)
		if buildErr != nil {
			lastErr = buildErr
			continue
		}
		p.idxChecksumOK = decodeErr == nil
		p.idxErr = decodeErr
		if decodeErr != nil {
			// A checksum mismatch is the expected recovery case; keep the
			// plan so object-level identity checks can still run.
			return p, &Issue{
				Code:     CodeIndexChecksum,
				Severity: SeverityError,
				Message:  fmt.Sprintf("index checksum validation failed: %v", decodeErr),
				Path:     idxPath,
				Offset:   -1,
			}
		}
		return p, nil
	}

	return nil, &Issue{
		Code:     CodeIndexMalformed,
		Severity: SeverityError,
		Message:  fmt.Sprintf("cannot decode index %q: %v", idxPath, lastErr),
		Path:     idxPath,
		Offset:   -1,
	}
}

// buildPlan copies the decoded MemoryIndex into compact columns.
func buildPlan(mem *idxfile.MemoryIndex, formatName string, idSize int) (*plan, error) {
	it, err := mem.Entries()
	if err != nil {
		return nil, err
	}
	defer func() { _ = it.Close() }()

	p := &plan{idSize: idSize, format: formatName}
	for {
		e, err := it.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		p.names = append(p.names, e.Hash.Bytes()...)
		p.hashOff = append(p.hashOff, int64(e.Offset))
		p.hashCRC = append(p.hashCRC, e.CRC32)
	}
	n := len(p.hashOff)
	if len(p.names) != n*idSize {
		return nil, fmt.Errorf("idx name table size %d is not a multiple of id size %d", len(p.names), idSize)
	}
	p.offOrder = make([]int32, n)
	for i := range p.offOrder {
		p.offOrder[i] = int32(i)
	}
	sort.SliceStable(p.offOrder, func(i, j int) bool {
		return p.hashOff[p.offOrder[i]] < p.hashOff[p.offOrder[j]]
	})
	p.packChecksum = mem.PackfileChecksum.Bytes()
	return p, nil
}

// findIndexPath returns the idx sibling of a pack path when present.
func findIndexPath(packPath, explicit string) (string, bool) {
	if explicit != "" {
		if fi, err := os.Stat(explicit); err == nil && !fi.IsDir() {
			return explicit, true
		}
		return explicit, false // caller reports the missing explicit path
	}
	if strings.HasSuffix(packPath, ".pack") {
		candidate := packPath[:len(packPath)-len(".pack")] + ".idx"
		if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() {
			return candidate, true
		}
	}
	return "", false
}

// packHeader is the parsed 12-byte pack header.
type packHeader struct {
	version uint32
	count   uint32
}

// readPackHeaderAt reads and validates the pack magic/version/count. It does
// not treat a bad magic as a Go error: the caller turns it into an issue.
func readPackHeaderAt(f *os.File, size int64) (packHeader, *Issue) {
	var hdr [12]byte
	n, err := f.ReadAt(hdr[:], 0)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return packHeader{}, &Issue{
			Code: CodePackTooShort, Severity: SeverityError, Offset: 0,
			Message: fmt.Sprintf("cannot read pack header: %v", err),
		}
	}
	if n < 8 {
		return packHeader{}, &Issue{
			Code: CodePackTooShort, Severity: SeverityError, Offset: 0,
			Message: fmt.Sprintf("pack is too short (%d bytes) to contain a PACK header", size),
		}
	}
	if string(hdr[:4]) != packSignature {
		return packHeader{}, &Issue{
			Code: CodePackSignature, Severity: SeverityError, Offset: 0,
			Message: fmt.Sprintf("bad pack signature %q: want %q", hex.EncodeToString(hdr[:4]), packSignature),
		}
	}
	version := uint32(hdr[4])<<24 | uint32(hdr[5])<<16 | uint32(hdr[6])<<8 | uint32(hdr[7])
	if version != 2 {
		return packHeader{}, &Issue{
			Code: CodePackVersion, Severity: SeverityError, Offset: 4,
			Message: fmt.Sprintf("unsupported pack version %d (only version 2 is supported)", version),
		}
	}
	count := uint32(hdr[8])<<24 | uint32(hdr[9])<<16 | uint32(hdr[10])<<8 | uint32(hdr[11])
	return packHeader{version: version, count: count}, nil
}

// entryHeader is the parsed leading header of one pack entry.
type entryHeader struct {
	diskType    plumbing.ObjectType
	size        uint64
	headerLen   int // bytes consumed by the type+size variable-length header
	ofsDistance int64
	baseHash    []byte // REF delta base ID (slice into prefix)
	baseRefLen  int    // bytes consumed by the base reference
	contentOff  int64  // absolute offset of the compressed payload
}

// parseEntryHeader parses an entry header from prefix bytes read at offset.
// idSize is the object ID size (20 for SHA-1, 32 for SHA-256).
func parseEntryHeader(prefix []byte, offset int64, idSize int) (entryHeader, error) {
	if len(prefix) == 0 {
		return entryHeader{}, io.ErrUnexpectedEOF
	}
	first := prefix[0]
	typ := packutil.ObjectType(first)
	if !typ.Valid() {
		return entryHeader{}, fmt.Errorf("%w: invalid object type byte 0x%02x at offset %d",
			ErrMalformedEntry, first, offset)
	}

	size, n, err := readSizeVarint(first, prefix[1:])
	if err != nil {
		return entryHeader{}, err
	}
	eh := entryHeader{
		diskType:  typ,
		size:      size,
		headerLen: 1 + n,
	}
	pos := eh.headerLen

	switch typ {
	case plumbing.OFSDeltaObject:
		dist, used, err := readOFSDistance(prefix[pos:])
		if err != nil {
			return entryHeader{}, fmt.Errorf("read OFS delta base at offset %d: %w", offset, err)
		}
		if err := validateOFSDeltaBase(offset, dist); err != nil {
			return entryHeader{}, err
		}
		eh.ofsDistance = dist
		eh.baseRefLen = used
		pos += used
	case plumbing.REFDeltaObject:
		if pos+idSize > len(prefix) {
			return entryHeader{}, io.ErrUnexpectedEOF
		}
		eh.baseHash = prefix[pos : pos+idSize]
		eh.baseRefLen = idSize
		pos += idSize
	}
	eh.contentOff = offset + int64(pos)
	return eh, nil
}

// ErrMalformedEntry marks an unparseable entry header; the audit maps it to
// the CodeHeaderInvalid issue.
var ErrMalformedEntry = errors.New("malformed pack entry header")

// readSizeVarint mirrors packutil.VariableLengthSize but reports the number
// of continuation bytes consumed after the first byte.
func readSizeVarint(first byte, rest []byte) (uint64, int, error) {
	size := uint64(first & 0x0f)
	if first&0x80 == 0 {
		return size, 0, nil
	}
	shift := uint(4)
	for i := range len(rest) {
		b := rest[i]
		if shift > 64-7 {
			return 0, 0, packutil.ErrLengthOverflow
		}
		size |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return size, i + 1, nil
		}
		shift += 7
	}
	return 0, 0, io.ErrUnexpectedEOF
}

// readOFSDistance decodes the git OFS-delta negative-offset encoding:
//
//	dheader[pos] = ofs & 127;
//	while (ofs >>= 7) dheader[--pos] = 128 | (--ofs & 127);
//
// It returns the positive distance from the delta entry's offset to its base
// entry's offset and the number of bytes consumed.
func readOFSDistance(b []byte) (int64, int, error) {
	if len(b) == 0 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	v := int64(b[0] & 0x7f)
	n := 1
	for b[n-1]&0x80 != 0 {
		if n >= len(b) {
			return 0, 0, io.ErrUnexpectedEOF
		}
		if v >= (1<<63-1-127)>>7 {
			return 0, 0, fmt.Errorf("OFS offset overflow")
		}
		v++
		v = (v << 7) + int64(b[n]&0x7f)
		n++
	}
	return v, n, nil
}

// validateOFSDeltaBase mirrors packfile.ValidateOFSDeltaBase without importing
// the packfile package internals (the exported helper is also available, but
// keeping the rule local makes the audit's bound explicit).
func validateOFSDeltaBase(deltaOffset, distance int64) error {
	if distance <= 0 || distance >= deltaOffset {
		return fmt.Errorf("%w: invalid OFS delta offset %d at delta offset %d",
			ErrMalformedEntry, distance, deltaOffset)
	}
	return nil
}

// readPrefixAt reads up to want bytes starting at off. A short read returns
// the bytes obtained together with the underlying error; callers decide.
func readPrefixAt(f *os.File, off int64, want int) ([]byte, error) {
	buf := make([]byte, want)
	n, err := f.ReadAt(buf, off)
	return buf[:n], err
}

// absPath returns the absolute form of p.
func absPath(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// hexEncode is a small helper for ID bytes.
func hexEncode(b []byte) string { return hex.EncodeToString(b) }
