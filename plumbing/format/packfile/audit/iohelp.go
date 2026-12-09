package audit

import (
	"compress/zlib"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
)

// errInflatedSizeShort is returned when an entry inflates to fewer bytes
// than its header declared.
var errInflatedSizeShort = errors.New("audit: inflated object size is shorter than declared")

// errInflatedSizeLong is returned when an entry produces more bytes than its
// header declared.
var errInflatedSizeLong = errors.New("audit: inflated object exceeds declared size")

// bufferedCopy copies from zr to dst using a pooled-ish fixed buffer and
// enforces the exact declared inflated length. It returns the number of bytes
// written. A mismatch is reported as an error so callers can attribute the
// failure to the entry being audited.
func copyInflated(dst io.Writer, zr io.Reader, declared int64) (int64, error) {
	buf := make([]byte, 32<<10)
	var n int64
	for {
		nr, readErr := zr.Read(buf)
		if nr > 0 {
			if n+int64(nr) > declared {
				// Write the legal prefix so callers hashing a stream keep a
				// consistent prefix, then report the overrun.
				remain := declared - n
				if remain > 0 {
					_, _ = dst.Write(buf[:remain])
				}
				return n + int64(remain), errInflatedSizeLong
			}
			w, werr := dst.Write(buf[:nr])
			n += int64(w)
			if werr != nil {
				return n, werr
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return n, readErr
		}
	}
	if n != declared {
		return n, fmt.Errorf("%w: got %d, header declares %d", errInflatedSizeShort, n, declared)
	}
	return n, nil
}

// openZlib opens a zlib stream confined to the byte range [contentOff, end).
func openZlib(f *os.File, contentOff, end int64) (io.ReadCloser, error) {
	sr := io.NewSectionReader(f, contentOff, end-contentOff)
	zr, err := zlib.NewReader(sr)
	if err != nil {
		return nil, err
	}
	return zr, nil
}

// inflateEntry streams an entry's compressed payload into dst, enforcing the
// declared inflated size.
func inflateEntry(f *os.File, contentOff, end, declared int64, dst io.Writer) error {
	zr, err := openZlib(f, contentOff, end)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	_, err = copyInflated(dst, zr, declared)
	return err
}

// inflateEntryBytes fully inflates an entry payload into a byte slice,
// bounded by the declared size plus one sentinel byte.
func inflateEntryBytes(f *os.File, contentOff, end, declared int64) ([]byte, error) {
	zr, err := openZlib(f, contentOff, end)
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	return readInflatedBytes(zr, declared)
}

// readInflatedBytes drains a zlib reader into a byte slice bounded by the
// declared length plus one sentinel byte.
func readInflatedBytes(zr io.Reader, declared int64) ([]byte, error) {
	lr := io.LimitReader(zr, declared+1)
	out, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(out)) != declared {
		if int64(len(out)) > declared {
			return nil, errInflatedSizeLong
		}
		return nil, fmt.Errorf("%w: got %d, header declares %d", errInflatedSizeShort, len(out), declared)
	}
	return out, nil
}

// crc32Range computes the IEEE CRC32 of the raw pack bytes [off, end).
func crc32Range(f *os.File, off, end int64) (uint32, error) {
	h := crc32.NewIEEE()
	sr := io.NewSectionReader(f, off, end-off)
	buf := make([]byte, 64<<10)
	if _, err := io.CopyBuffer(h, sr, buf); err != nil {
		return 0, err
	}
	return h.Sum32(), nil
}
