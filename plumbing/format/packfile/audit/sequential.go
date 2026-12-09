package audit

import (
	"bufio"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/go-git/go-git/v6/plumbing"
)

// runSequential audits a pack without an idx by walking entries in stream
// order. Entry boundaries are recovered exactly: after inflating an entry to
// its declared length and consuming the zlib end, the bufio look-ahead is
// subtracted from the kernel file offset and the reader is repositioned at
// the logical next entry.
//
// This mode provides structural checks, recomputed identities for every
// entry and full OFS/REF chain resolution (REF bases resolve only when an
// idx-less chain happens to be self-contained via offsets; without an index
// REF hashes cannot be mapped to offsets and are reported). The idx-backed
// path is preferred for stores that have an index, which every real Git
// object store does.
func (r *packRun) runSequential(ctx context.Context) error {
	sf, err := os.Open(r.cp.Target.Path)
	if err != nil {
		return fmt.Errorf("open pack for sequential scan: %w", err)
	}
	defer func() { _ = sf.Close() }()

	br := bufio.NewReaderSize(sf, 1<<16)
	startOrdinal := r.cp.NextOrdinal
	if r.cp.NextOffset > 0 && startOrdinal > 0 {
		if _, err := sf.Seek(r.cp.NextOffset, io.SeekStart); err != nil {
			return err
		}
	} else {
		if _, err := sf.Seek(12, io.SeekStart); err != nil {
			return err
		}
	}
	br.Reset(sf)

	r.batchIdx = len(r.cp.Batches)
	total := r.cp.TotalOrdinals
	ordinal := startOrdinal
	batchStart := ordinal
	var recs []*ObjectRecord

	flush := func(endOrdinal int) error {
		if len(recs) == 0 {
			return nil
		}
		if err := r.commitBatch(batchStart, endOrdinal, recs); err != nil {
			return err
		}
		recs = nil
		batchStart = endOrdinal
		return nil
	}

	for ordinal < total {
		if err := ctx.Err(); err != nil {
			return err
		}

		offset, err := sf.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		// The buffered reader was reset at the last boundary, so the kernel
		// position is the logical entry offset.
		_ = offset

		prefix, _ := readPrefixAt(r.f, offset, 128)
		eh, herr := parseEntryHeader(prefix, offset, r.idSize())
		if herr != nil {
			rec := newSeqRecord(ordinal, r.batchIdx, offset)
			addRecordIssue(rec, CodeHeaderInvalid, SeverityError, r.cp.Target.Path,
				fmt.Sprintf("parse entry header at offset %d: %v", offset, herr))
			finalizeStatus(rec)
			r.agg.annotateDuplicate(rec, r.cp.Target.Path)
			_ = r.agg.observe(rec)
			recs = append(recs, rec)
			r.truncated = true
			if err := flush(ordinal + 1); err != nil {
				return err
			}
			return nil
		}

		// Consume the header and base reference bytes from the streaming
		// reader so the zlib reader starts at the payload.
		headerBytes := int64(eh.headerLen + eh.baseRefLen)
		if _, err := io.CopyN(io.Discard, br, headerBytes); err != nil {
			rec := newSeqRecord(ordinal, r.batchIdx, offset)
			rec.DiskType = eh.diskType.String()
			addRecordIssue(rec, CodeObjectTruncated, SeverityError, r.cp.Target.Path,
				fmt.Sprintf("read entry header at offset %d: %v", offset, err))
			finalizeStatus(rec)
			_ = r.agg.observe(rec)
			recs = append(recs, rec)
			r.truncated = true
			if err := flush(ordinal + 1); err != nil {
				return err
			}
			return nil
		}

		rec := newSeqRecord(ordinal, r.batchIdx, offset)
		rec.ContentOffset = eh.contentOff
		rec.DeclaredSize = int64(eh.size)
		rec.DiskType = eh.diskType.String()
		rec.CRCMatch = true // no idx CRC to compare in sequential mode
		if eh.diskType == plumbing.OFSDeltaObject {
			rec.BaseOffset = offset - eh.ofsDistance
		}
		if len(eh.baseHash) > 0 {
			rec.BaseOID = hexEncode(eh.baseHash)
		}

		zr, zerr := zlib.NewReader(br)
		if zerr != nil {
			r.addInflateIssue(rec, &eh, zerr)
			finalizeStatus(rec)
			_ = r.agg.observe(rec)
			recs = append(recs, rec)
			r.truncated = true
			if err := flush(ordinal + 1); err != nil {
				return err
			}
			return nil
		}

		if !eh.diskType.IsDelta() {
			h := plumbing.NewHasher(r.objectFormat(), eh.diskType, int64(eh.size))
			_, cerr := copyInflated(h, zr, int64(eh.size))
			_ = zr.Close()
			if cerr != nil {
				r.addInflateIssue(rec, &eh, cerr)
				finalizeStatus(rec)
				_ = r.agg.observe(rec)
				recs = append(recs, rec)
				if isTruncationErr(cerr) {
					r.truncated = true
				}
				if err := flush(ordinal + 1); err != nil {
					return err
				}
				return nil
			}
			oid := h.Sum().Bytes()
			rec.OID = hexEncode(oid)
			rec.Size = int64(eh.size)
			rec.Type = eh.diskType.String()
		} else {
			delta, derr := readInflatedBytes(zr, int64(eh.size))
			_ = zr.Close()
			if derr != nil {
				r.addInflateIssue(rec, &eh, derr)
				finalizeStatus(rec)
				_ = r.agg.observe(rec)
				recs = append(recs, rec)
				if isTruncationErr(derr) {
					r.truncated = true
				}
				if err := flush(ordinal + 1); err != nil {
					return err
				}
				return nil
			}
			rc, rerr := r.resolver.resolveDelta(ordinal, offset, &eh, delta)
			if rerr != nil {
				mapChainIssue(rec, rerr, r.cp.Target.Path)
			} else {
				rec.Type = rc.canonicalType.String()
				rec.Size = rc.size
				rec.ChainDepth = rc.depth
				rec.Chain = rc.steps
				rec.OID = hexEncode(rc.oid)
				if len(rc.immediateBaseOID) > 0 {
					rec.BaseOID = hexEncode(rc.immediateBaseOID)
				}
			}
		}

		// Recover the exact next-entry offset from the buffered reader.
		kernel, kerr := sf.Seek(0, io.SeekCurrent)
		if kerr != nil {
			return kerr
		}
		nextOff := kernel - int64(br.Buffered())
		if nextOff <= offset || nextOff > r.packSize {
			// Boundary accounting went wrong or the pack is truncated; record
			// and stop rather than risk skipping entries.
			addRecordIssue(rec, CodeObjectTruncated, SeverityError, r.cp.Target.Path,
				fmt.Sprintf("cannot locate next entry boundary after offset %d (computed %d, pack size %d)", offset, nextOff, r.packSize))
			r.truncated = true
		}
		r.cp.NextOffset = nextOff

		finalizeStatus(rec)
		r.agg.annotateDuplicate(rec, r.cp.Target.Path)
		_ = r.agg.observe(rec)
		recs = append(recs, rec)
		ordinal++

		if len(recs) >= r.cfg.batchSize {
			if err := flush(ordinal); err != nil {
				return err
			}
		}

		if r.truncated {
			if err := flush(ordinal); err != nil {
				return err
			}
			return nil
		}

		if _, err := sf.Seek(nextOff, io.SeekStart); err != nil {
			return err
		}
		br.Reset(sf)
	}

	if err := flush(ordinal); err != nil {
		return err
	}
	return nil
}

func newSeqRecord(ordinal, batch int, offset int64) *ObjectRecord {
	return &ObjectRecord{
		Ordinal: ordinal,
		Batch:   batch,
		Offset:  offset,
		Status:  StatusOK,
	}
}

// mapChainIssue attaches a structured chain failure to a record.
func mapChainIssue(rec *ObjectRecord, err error, path string) {
	if ci, ok := errors.AsType[*chainIssue](err); ok {
		sev := ci.Severity
		if sev == "" {
			sev = SeverityError
		}
		rec.Issues = append(rec.Issues, Issue{
			Code: ci.Code, Severity: sev, Message: ci.Message,
			Offset: ci.Offset, Ordinal: rec.Ordinal, ChainDepth: ci.Depth, Path: path,
		})
		return
	}
	addRecordIssue(rec, CodeDeltaInvalid, SeverityError, path, err.Error())
}
