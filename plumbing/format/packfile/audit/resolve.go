package audit

import (
	"bytes"
	"container/list"
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/go-git/go-git/v6/plumbing"
	configfmt "github.com/go-git/go-git/v6/plumbing/format/config"
)

// chainIssue carries a structured delta-chain failure so the engine can map
// it to the right Code*.
type chainIssue struct {
	Code     string
	Severity Severity
	Message  string
	Depth    int
	Offset   int64
}

func (e *chainIssue) Error() string { return e.Message }

// contentRef is a resolved object's canonical content, either held in memory
// or spilled to a temporary file when it is large.
type contentRef struct {
	typ       plumbing.ObjectType
	size      int64
	oid       []byte
	mem       []byte
	file      *os.File
	spillPath string
}

func (r *contentRef) readerAt() io.ReaderAt {
	if r.mem != nil {
		return bytes.NewReader(r.mem)
	}
	return r.file
}

func (r *contentRef) release() {
	if r.file != nil {
		_ = r.file.Close()
		if r.spillPath != "" {
			_ = os.Remove(r.spillPath)
		}
	}
}

// contentCache is an LRU cache of resolved bases with a total byte budget.
// Spilled refs cost no heap bytes but still count as entries.
type contentCache struct {
	maxBytes   int64
	maxEntries int
	usedBytes  int64
	items      map[int64]*cacheNode
	lru        *list.List
}

type cacheNode struct {
	off   int64
	ref   *contentRef
	bytes int64
	elem  *list.Element
}

func newContentCache(maxBytes int64, maxEntries int) *contentCache {
	if maxEntries <= 0 {
		maxEntries = DefaultCacheEntries
	}
	return &contentCache{
		maxBytes:   maxBytes,
		maxEntries: maxEntries,
		items:      make(map[int64]*cacheNode),
		lru:        list.New(),
	}
}

func (c *contentCache) get(off int64) *contentRef {
	node, ok := c.items[off]
	if !ok {
		return nil
	}
	c.lru.MoveToFront(node.elem)
	return node.ref
}

func (c *contentCache) put(off int64, ref *contentRef) {
	if c == nil {
		return
	}
	if existing, ok := c.items[off]; ok {
		c.lru.Remove(existing.elem)
		c.usedBytes -= existing.bytes
		delete(c.items, off)
		existing.ref.release()
	}
	var nb int64
	if ref.mem != nil {
		nb = int64(len(ref.mem))
	}
	node := &cacheNode{off: off, ref: ref, bytes: nb}
	node.elem = c.lru.PushFront(node)
	c.items[off] = node
	c.usedBytes += nb

	for c.lru.Len() > c.maxEntries || (c.maxBytes > 0 && c.usedBytes > c.maxBytes) {
		oldest := c.lru.Back()
		if oldest == nil {
			break
		}
		n := oldest.Value.(*cacheNode)
		c.lru.Remove(oldest)
		delete(c.items, n.off)
		c.usedBytes -= n.bytes
		n.ref.release()
	}
}

func (c *contentCache) close() {
	if c == nil {
		return
	}
	for _, n := range c.items {
		n.ref.release()
	}
	c.items = make(map[int64]*cacheNode)
	c.lru.Init()
	c.usedBytes = 0
}

// materialSink accumulates delta output in memory up to LargeObjectThreshold
// and then spills the remainder (and the accumulated prefix) to a temp file.
type materialSink struct {
	dir  string
	buf  bytes.Buffer
	file *os.File
	path string
	n    int64
}

func newMaterialSink(dir string) *materialSink {
	return &materialSink{dir: dir}
}

func (m *materialSink) Write(p []byte) (int, error) {
	m.n += int64(len(p))
	if m.file == nil && m.n > LargeObjectThreshold {
		f, err := os.CreateTemp(m.dir, "audit-base-*.obj")
		if err != nil {
			return 0, err
		}
		m.file = f
		m.path = f.Name()
		if m.buf.Len() > 0 {
			if _, err := f.Write(m.buf.Bytes()); err != nil {
				_ = f.Close()
				_ = os.Remove(m.path)
				return 0, err
			}
			m.buf.Reset()
		}
	}
	if m.file != nil {
		return m.file.Write(p)
	}
	return m.buf.Write(p)
}

func (m *materialSink) ref(typ plumbing.ObjectType, size int64, oid []byte) *contentRef {
	r := &contentRef{typ: typ, size: size, oid: oid}
	if m.file != nil {
		_ = m.file.Sync()
		r.file = m.file
		r.spillPath = m.path
	} else {
		r.mem = append([]byte(nil), m.buf.Bytes()...)
	}
	return r
}

// chainNode is one link in a walked delta chain.
type chainNode struct {
	ordinal int
	offset  int64
	eh      *entryHeader
}

// resolvedChain is the outcome of resolving one delta record.
type resolvedChain struct {
	depth            int
	canonicalType    plumbing.ObjectType
	size             int64
	oid              []byte
	immediateBaseOID []byte
	steps            []ChainStep
}

// chainResolver walks and resolves delta chains against a pack file. It is
// single-goroutine use.
type chainResolver struct {
	f        *os.File
	packSize int64
	plan     *plan
	cfg      *Config
	format   configfmt.ObjectFormat
	idSize   int
	cache    *contentCache
	spillDir string
}

func newChainResolver(f *os.File, packSize int64, p *plan, cfg *Config, formatName string, cache *contentCache, spillDir string) *chainResolver {
	fmtObj := configfmt.SHA1
	if formatName == string(configfmt.SHA256) {
		fmtObj = configfmt.SHA256
	}
	idSize := 20
	if formatName == string(configfmt.SHA256) {
		idSize = 32
	}
	return &chainResolver{
		f: f, packSize: packSize, plan: p, cfg: cfg,
		format: fmtObj, idSize: idSize, cache: cache, spillDir: spillDir,
	}
}

// rangeEnd returns the exclusive end offset of the entry at ordinal.
func (r *chainResolver) rangeEnd(ordinal int) int64 {
	if r.plan != nil && ordinal >= 0 && ordinal < r.plan.count() {
		if ordinal+1 < r.plan.count() {
			return r.plan.offsetAtOrdinal(ordinal + 1)
		}
		return r.packSize - int64(r.idSize)
	}
	// Without an index the payload is self-delimiting via zlib; callers use
	// inflateAt and do not need a bound.
	return r.packSize
}

// headerAt parses the entry header at an arbitrary pack offset.
func (r *chainResolver) headerAt(off int64) (*entryHeader, int, error) {
	prefix, err := readPrefixAt(r.f, off, 128)
	if err != nil && len(prefix) == 0 {
		return nil, -1, err
	}
	eh, perr := parseEntryHeader(prefix, off, r.idSize)
	if perr != nil {
		return nil, -1, perr
	}
	ord := -1
	if r.plan != nil {
		ord = r.plan.ordinalByOffset(off)
	}
	return &eh, ord, nil
}

// resolveDelta walks the chain from the delta record and applies every link
// from the root upward, caching resolved bases. delta is the already
// inflated instruction stream of the record itself.
func (r *chainResolver) resolveDelta(recOrdinal int, recOff int64, recEH *entryHeader, delta []byte) (*resolvedChain, error) {
	path := []chainNode{{ordinal: recOrdinal, offset: recOff, eh: recEH}}
	seen := map[int64]int{recOff: 0}

	// Walk backward to the non-delta root, with cycle and depth guards.
	cur := recEH
	curOff := recOff
	for cur.diskType.IsDelta() {
		var baseOff int64
		switch cur.diskType {
		case plumbing.OFSDeltaObject:
			baseOff = curOff - cur.ofsDistance
		case plumbing.REFDeltaObject:
			if r.plan == nil {
				return nil, &chainIssue{
					Code: CodeBaseExternal, Severity: SeverityError, Offset: curOff,
					Message: fmt.Sprintf("ref-delta base %s cannot be resolved without an index", hexEncode(cur.baseHash)),
				}
			}
			off, ok := r.plan.offsetByHash(cur.baseHash)
			if !ok {
				return nil, &chainIssue{
					Code: CodeBaseMissing, Severity: SeverityError, Offset: curOff,
					Message: fmt.Sprintf("ref-delta base %s is not present in the pack index", hexEncode(cur.baseHash)),
				}
			}
			baseOff = off
		}

		if baseOff <= 0 || baseOff >= r.packSize {
			return nil, &chainIssue{
				Code: CodeBaseOffset, Severity: SeverityError, Offset: curOff,
				Message: fmt.Sprintf("delta base offset %d is outside the pack (size %d)", baseOff, r.packSize),
			}
		}
		if prev, cyclic := seen[baseOff]; cyclic {
			cycle := path[prev:]
			loc := cycle[len(cycle)-1].offset
			return nil, &chainIssue{
				Code: CodeChainCycle, Severity: SeverityError, Offset: loc, Depth: len(path) - 1,
				Message: fmt.Sprintf("delta chain cycle at offset %d: %s", loc, formatCycle(cycle)),
			}
		}

		beh, ord, err := r.headerAt(baseOff)
		if err != nil {
			return nil, &chainIssue{
				Code: CodeHeaderInvalid, Severity: SeverityError, Offset: baseOff,
				Message: fmt.Sprintf("cannot parse delta base header at offset %d: %v", baseOff, err),
			}
		}
		seen[baseOff] = len(path)
		path = append(path, chainNode{ordinal: ord, offset: baseOff, eh: beh})

		depth := len(path) - 1
		if depth > r.cfg.maxDeltaDepth {
			return nil, &chainIssue{
				Code: CodeChainTooDeep, Severity: SeverityError, Offset: recOff, Depth: depth,
				Message: fmt.Sprintf("delta chain depth %d exceeds limit %d", depth, r.cfg.maxDeltaDepth),
			}
		}

		cur = beh
		curOff = baseOff
	}

	root := path[len(path)-1]
	if root.eh == nil || root.eh.diskType.IsDelta() {
		return nil, &chainIssue{
			Code: CodeDeltaInvalid, Severity: SeverityError, Offset: root.offset,
			Message: "delta chain has no non-delta root",
		}
	}
	canonicalType := root.eh.diskType

	// Resolve the root content (cache first).
	current, err := r.resolveRoot(root)
	if err != nil {
		return nil, err
	}

	// Apply links from the node directly above the root down to the record.
	var immediateBase *contentRef
	for i := len(path) - 2; i >= 0; i-- {
		node := path[i]
		var dbytes []byte
		if i == 0 {
			dbytes = delta
		} else {
			end := r.rangeEnd(node.ordinal)
			dbytes, err = inflateEntryBytes(r.f, node.eh.contentOff, end, int64(node.eh.size))
			if err != nil {
				return nil, &chainIssue{
					Code: CodeDeltaInvalid, Severity: SeverityError, Offset: node.offset,
					Message: fmt.Sprintf("cannot inflate delta at offset %d: %v", node.offset, err),
				}
			}
		}

		sink := newMaterialSink(r.spillDir)
		targetSz, oid, err := applyDeltaTo(sink, current.readerAt(), current.size, dbytes, canonicalType, r.format)
		if err != nil {
			return nil, &chainIssue{
				Code: CodeDeltaInvalid, Severity: SeverityError, Offset: node.offset, Depth: len(path) - 1 - i,
				Message: fmt.Sprintf("delta application failed at offset %d: %v", node.offset, err),
			}
		}
		ref := sink.ref(canonicalType, int64(targetSz), oid)
		r.cache.put(node.offset, ref)
		current = ref
		if i == 1 {
			immediateBase = ref
		}
	}

	final := current
	chainDepth := len(path) - 1
	steps := make([]ChainStep, 0, len(path))
	for i, n := range path {
		step := ChainStep{Ordinal: n.ordinal, Offset: n.offset, DiskType: n.eh.diskType.String()}
		if ref := r.cache.get(n.offset); ref != nil && i > 0 {
			step.OID = hexEncode(ref.oid)
		}
		steps = append(steps, step)
	}

	res := &resolvedChain{
		depth:         chainDepth,
		canonicalType: canonicalType,
		size:          final.size,
		oid:           append([]byte(nil), final.oid...),
		steps:         steps,
	}
	if immediateBase != nil {
		res.immediateBaseOID = append([]byte(nil), immediateBase.oid...)
	} else if len(path) == 2 {
		// Record's only base is the root.
		res.immediateBaseOID = append([]byte(nil), rootOID(r.cache, root.offset)...)
	}
	return res, nil
}

// rootOID returns the cached canonical OID of a chain root.
func rootOID(c *contentCache, off int64) []byte {
	if ref := c.get(off); ref != nil {
		return ref.oid
	}
	return nil
}

// resolveRoot inflates and hashes a non-delta root entry, caching the
// materialized content.
func (r *chainResolver) resolveRoot(root chainNode) (*contentRef, error) {
	if ref := r.cache.get(root.offset); ref != nil {
		return ref, nil
	}
	end := r.rangeEnd(root.ordinal)
	h := plumbing.NewHasher(r.format, root.eh.diskType, int64(root.eh.size))
	sink := newMaterialSink(r.spillDir)
	mw := io.MultiWriter(sink, h)
	if err := inflateEntry(r.f, root.eh.contentOff, end, int64(root.eh.size), mw); err != nil {
		return nil, &chainIssue{
			Code: CodeInflate, Severity: SeverityError, Offset: root.offset,
			Message: fmt.Sprintf("cannot inflate chain root at offset %d: %v", root.offset, err),
		}
	}
	oid := h.Sum().Bytes()
	ref := sink.ref(root.eh.diskType, int64(root.eh.size), oid)
	r.cache.put(root.offset, ref)
	return ref, nil
}

func formatCycle(path []chainNode) string {
	var b bytes.Buffer
	for i, n := range path {
		if i > 0 {
			b.WriteString(" -> ")
		}
		fmt.Fprintf(&b, "@%d", n.offset)
	}
	return b.String()
}

// applyDeltaTo applies the delta instruction stream to base (sized baseSize),
// writing the resolved object to dst while hashing it with the canonical
// object header. It mirrors the strict checks in
// plumbing/format/packfile/patch_delta.go.
func applyDeltaTo(dst io.Writer, base io.ReaderAt, baseSize int64, delta []byte,
	typ plumbing.ObjectType, formatName configfmt.ObjectFormat,
) (uint64, []byte, error) {
	if len(delta) < 2 {
		return 0, nil, errors.New("delta too short")
	}
	srcSz, rest, err := decodeDeltaSizeBytes(delta)
	if err != nil {
		return 0, nil, err
	}
	if int64(srcSz) != baseSize {
		return 0, nil, fmt.Errorf("delta source size %d does not match base size %d", srcSz, baseSize)
	}
	targetSz, ops, err := decodeDeltaSizeBytes(rest)
	if err != nil {
		return 0, nil, err
	}
	if targetSz > math.MaxInt {
		return 0, nil, errors.New("delta target size overflow")
	}
	if err := validateDeltaOpsBytes(ops, srcSz, targetSz); err != nil {
		return 0, nil, err
	}

	hasher := plumbing.NewHasher(formatName, typ, int64(targetSz))
	mw := io.MultiWriter(dst, hasher)
	sr := io.NewSectionReader(base, 0, baseSize)
	buf := make([]byte, 32<<10)

	cur := ops
	remaining := targetSz
	for remaining > 0 {
		if len(cur) == 0 {
			return 0, nil, errors.New("truncated delta operations")
		}
		cmd := cur[0]
		cur = cur[1:]
		switch {
		case cmd&0x80 != 0: // copy from base
			offset, after, err := decodeOffsetBytes(cmd, cur)
			if err != nil {
				return 0, nil, err
			}
			cur = after
			sz, after, err := decodeSizeBytes(cmd, cur)
			if err != nil {
				return 0, nil, err
			}
			cur = after
			if sz == 0 {
				sz = maxCopySizeBytes
			}
			if uint64(sz) > remaining || uint64(offset)+uint64(sz) > uint64(srcSz) {
				return 0, nil, errors.New("delta copy out of bounds")
			}
			if _, err := sr.Seek(int64(offset), io.SeekStart); err != nil {
				return 0, nil, err
			}
			lr := io.LimitReader(sr, int64(sz))
			if _, err := io.CopyBuffer(mw, lr, buf); err != nil {
				return 0, nil, err
			}
			remaining -= sz
		case cmd != 0: // insert literal bytes from the delta stream
			sz := uint64(cmd)
			if sz > remaining || uint64(len(cur)) < sz {
				return 0, nil, errors.New("delta insert out of bounds")
			}
			if _, err := mw.Write(cur[:sz]); err != nil {
				return 0, nil, err
			}
			cur = cur[sz:]
			remaining -= sz
		default:
			return 0, nil, errors.New("invalid delta command 0x00")
		}
	}
	if len(cur) != 0 {
		return 0, nil, errors.New("delta stream has unconsumed bytes")
	}
	return targetSz, hasher.Sum().Bytes(), nil
}

const maxCopySizeBytes uint64 = 1 << 16

// decodeDeltaSizeBytes decodes a git delta LEB128 size and returns the rest.
func decodeDeltaSizeBytes(d []byte) (uint64, []byte, error) {
	var v uint64
	shift := uint(0)
	consumed := 0
	for i, b := range d {
		v |= uint64(b&0x7f) << shift
		consumed = i + 1
		if b&0x80 == 0 {
			break
		}
		shift += 7
		if shift > 63 {
			return 0, nil, errors.New("delta size overflow")
		}
	}
	if consumed == 0 || d[consumed-1]&0x80 != 0 {
		return 0, nil, errors.New("truncated delta size")
	}
	return v, d[consumed:], nil
}

var deltaOffsetMasks = []struct {
	mask  byte
	shift uint
}{
	{0x01, 0}, {0x02, 8}, {0x04, 16}, {0x08, 24},
}

var deltaSizeMasks = []struct {
	mask  byte
	shift uint
}{
	{0x10, 0}, {0x20, 8}, {0x40, 16},
}

func decodeOffsetBytes(cmd byte, d []byte) (uint64, []byte, error) {
	var off uint64
	for _, o := range deltaOffsetMasks {
		if cmd&o.mask != 0 {
			if len(d) == 0 {
				return 0, nil, errors.New("truncated delta offset")
			}
			off |= uint64(d[0]) << o.shift
			d = d[1:]
		}
	}
	return off, d, nil
}

func decodeSizeBytes(cmd byte, d []byte) (uint64, []byte, error) {
	var sz uint64
	for _, s := range deltaSizeMasks {
		if cmd&s.mask != 0 {
			if len(d) == 0 {
				return 0, nil, errors.New("truncated delta size")
			}
			sz |= uint64(d[0]) << s.shift
			d = d[1:]
		}
	}
	return sz, d, nil
}

// validateDeltaOpsBytes pre-validates the operation accounting so a crafted
// delta cannot drive an oversized allocation or loop.
func validateDeltaOpsBytes(ops []byte, srcSz, targetSz uint64) error {
	remaining := targetSz
	cur := ops
	for remaining > 0 {
		if len(cur) == 0 {
			return errors.New("truncated delta operations")
		}
		cmd := cur[0]
		cur = cur[1:]
		switch {
		case cmd&0x80 != 0:
			off, after, err := decodeOffsetBytes(cmd, cur)
			if err != nil {
				return err
			}
			cur = after
			sz, after, err := decodeSizeBytes(cmd, cur)
			if err != nil {
				return err
			}
			cur = after
			if sz == 0 {
				sz = maxCopySizeBytes
			}
			if sz > remaining || off+sz > srcSz || off+sz < off {
				return errors.New("delta copy out of bounds")
			}
			remaining -= sz
		case cmd != 0:
			sz := uint64(cmd)
			if sz > remaining || uint64(len(cur)) < sz {
				return errors.New("delta insert out of bounds")
			}
			cur = cur[sz:]
			remaining -= sz
		default:
			return errors.New("invalid delta command 0x00")
		}
	}
	if len(cur) != 0 {
		return errors.New("delta stream has unconsumed bytes")
	}
	return nil
}
