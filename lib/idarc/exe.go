package idarc

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// openRegularFile checks via os.Stat that path refers to a regular file before
// opening (preventing blocking on FIFOs/named pipes) and re-verifies the opened
// descriptor via f.Stat to guard against TOCTOU swaps.
func openRegularFile(path string) (*os.File, os.FileInfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("idarc: %s is not a regular file", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("idarc: %s is not a regular file", path)
	}
	return f, fi, nil
}

// readAtExact reads up to len(dst) bytes from r starting at off, tolerating
// io.EOF and returning the actual byte count read.
func readAtExact(r io.ReaderAt, dst []byte, off int64) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	n, err := r.ReadAt(dst, off)
	if err == io.EOF {
		return n, nil
	}
	return n, err
}

// IsExe checks whether path is a DOS MZ, Win16 NE, PE32/PE32+ executable, or
// DOS .COM file. For MZ/NE/PE executables it returns the calculated image end
// (overlay start offset) in bytes.
func IsExe(path string) (bool, int64, error) {
	f, fi, err := openRegularFile(path)
	if err != nil {
		return false, 0, err
	}
	defer f.Close()

	isEx, imageEnd := executableInfo(f, fi.Size(), path)
	return isEx, imageEnd, nil
}

// ExeSize calculates the executable image size from the PE, Win16 NE, or DOS MZ
// header of path. Returns 0 if path is not an MZ/NE/PE executable.
func ExeSize(path string) (int64, error) {
	f, fi, err := openRegularFile(path)
	if err != nil {
		return -1, err
	}
	defer f.Close()

	size := fi.Size()
	if size < 6 {
		return 0, nil
	}

	var mz [64]byte
	n, err := readAtExact(f, mz[:], 0)
	if err != nil || n < 6 {
		return 0, err
	}
	if !hasMZMagic(mz[:n]) {
		return 0, nil
	}

	if n >= 64 {
		if end, ok := peOrNEImageEnd(f, size, mz[:n]); ok {
			return end, nil
		}
	}

	if mzSize, ok := parseDOSMZSize(mz[:n]); ok {
		return mzSize, nil
	}
	return 0, nil
}

func hasMZMagic(b []byte) bool {
	return len(b) >= 2 && ((b[0] == 'M' && b[1] == 'Z') || (b[0] == 'Z' && b[1] == 'M'))
}

// parseDOSMZSize computes the 16-bit DOS MZ image size from its header.
// Per the MZ specification, when e_cblp (bytes in last page) is 0, the final
// 512-byte page is full, so total size is pages * 512 (not (pages-1)*512).
func parseDOSMZSize(mz []byte) (int64, bool) {
	if len(mz) < 6 || !hasMZMagic(mz) {
		return 0, false
	}
	lastPage := int64(binary.LittleEndian.Uint16(mz[2:4]))
	pages := int64(binary.LittleEndian.Uint16(mz[4:6]))
	if pages == 0 || lastPage > 512 {
		return 0, false
	}
	mzSize := pages * 512
	if lastPage != 0 {
		mzSize = (pages-1)*512 + lastPage
	}
	if mzSize <= 0 {
		return 0, false
	}
	if len(mz) >= 10 {
		hdrParas := int64(binary.LittleEndian.Uint16(mz[8:10]))
		if hdrParas*16 > mzSize {
			return 0, false
		}
	}
	return mzSize, true
}

// peOrNEImageEnd computes the exact executable image end for Win32/Win64 PE and
// Win16 NE executables. Returns (end, true) when a valid PE or NE header is
// present (even if there is no overlay, in which case end == size) so callers
// do not fall back to the 16-bit DOS stub size.
func peOrNEImageEnd(r io.ReaderAt, size int64, mz []byte) (int64, bool) {
	if len(mz) < 64 {
		return 0, false
	}
	extOff := int64(binary.LittleEndian.Uint32(mz[60:64]))
	if extOff < 64 || extOff+24 > size {
		return 0, false
	}

	var sig [4]byte
	if n, err := readAtExact(r, sig[:], extOff); err != nil || n < 4 {
		return 0, false
	}

	// Win32 / Win64 Portable Executable (PE\0\0).
	if sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 && sig[3] == 0 {
		var peHdr [24]byte
		if n, err := readAtExact(r, peHdr[:], extOff); err != nil || n < 24 {
			return 0, false
		}
		numSec := int(binary.LittleEndian.Uint16(peHdr[6:8]))
		optSize := int64(binary.LittleEndian.Uint16(peHdr[20:22]))
		secOff := extOff + 24 + optSize
		if numSec > 0 && numSec <= 96 && secOff+int64(numSec)*40 <= size {
			maxEnd := secOff + int64(numSec)*40
			var sec [40]byte
			for i := 0; i < numSec; i++ {
				if n, err := readAtExact(r, sec[:], secOff+int64(i)*40); err != nil || n < 40 {
					break
				}
				rawSize := int64(binary.LittleEndian.Uint32(sec[16:20]))
				rawPtr := int64(binary.LittleEndian.Uint32(sec[20:24]))
				if rawSize > 0 {
					end := rawPtr + rawSize
					if end > maxEnd {
						maxEnd = end
					}
				}
			}
			if maxEnd > size {
				maxEnd = size
			}
			return maxEnd, true
		}
		return 0, false
	}

	// Win16 New Executable (NE).
	if sig[0] == 'N' && sig[1] == 'E' && extOff+64 <= size {
		var neHdr [64]byte
		if n, err := readAtExact(r, neHdr[:], extOff); err == nil && n == 64 {
			if neEnd, ok := neImageEnd(r, size, extOff, neHdr[:]); ok {
				if neEnd > size {
					neEnd = size
				}
				return neEnd, true
			}
		}
	}

	return 0, false
}

func neImageEnd(r io.ReaderAt, size, neOff int64, neHdr []byte) (int64, bool) {
	segCount := int(binary.LittleEndian.Uint16(neHdr[0x1C:0x1E]))
	nresLen := int64(binary.LittleEndian.Uint16(neHdr[0x20:0x22]))
	segTabRel := int64(binary.LittleEndian.Uint16(neHdr[0x22:0x24]))
	resTabRel := int64(binary.LittleEndian.Uint16(neHdr[0x24:0x26]))
	rnameTabRel := int64(binary.LittleEndian.Uint16(neHdr[0x26:0x28]))
	nresOff := int64(binary.LittleEndian.Uint32(neHdr[0x2C:0x30]))
	alignShift := binary.LittleEndian.Uint16(neHdr[0x32:0x34])
	if alignShift == 0 {
		alignShift = 9
	}
	if alignShift > 16 || segCount > 512 || segTabRel < 64 {
		return 0, false
	}

	segTabOff := neOff + segTabRel
	if segTabOff+int64(segCount)*8 > size {
		return 0, false
	}

	maxEnd := segTabOff + int64(segCount)*8
	if nresOff > 0 && nresLen > 0 && nresOff+nresLen <= size && nresOff+nresLen > maxEnd {
		maxEnd = nresOff + nresLen
	}

	var segEnt [8]byte
	var relCntBuf [2]byte
	for i := 0; i < segCount; i++ {
		if n, err := readAtExact(r, segEnt[:], segTabOff+int64(i)*8); err != nil || n < 8 {
			break
		}
		secOff := int64(binary.LittleEndian.Uint16(segEnt[0:2]))
		if secOff == 0 {
			continue
		}
		segLen := int64(binary.LittleEndian.Uint16(segEnt[2:4]))
		if segLen == 0 {
			segLen = 65536
		}
		flags := binary.LittleEndian.Uint16(segEnt[4:6])
		segEnd := (secOff << alignShift) + segLen
		if (flags&0x0100) != 0 && segEnd+2 <= size {
			if n, err := readAtExact(r, relCntBuf[:], segEnd); err == nil && n == 2 {
				relCnt := int64(binary.LittleEndian.Uint16(relCntBuf[:]))
				segEnd += 2 + relCnt*8
			}
		}
		if segEnd <= size && segEnd > maxEnd {
			maxEnd = segEnd
		}
	}

	resTabOff := neOff + resTabRel
	rnameTabOff := neOff + rnameTabRel
	if resTabRel >= 64 && resTabOff < rnameTabOff && resTabOff+2 <= size {
		var shiftBuf [2]byte
		if n, err := readAtExact(r, shiftBuf[:], resTabOff); err == nil && n == 2 {
			resShift := binary.LittleEndian.Uint16(shiftBuf[:])
			if resShift <= 16 {
				pos := resTabOff + 2
				var typeHdr [8]byte
				var resEnt [12]byte
				for blk := 0; blk < 512 && pos+2 <= size && pos < rnameTabOff; blk++ {
					if n, err := readAtExact(r, typeHdr[:2], pos); err != nil || n < 2 {
						break
					}
					typeID := binary.LittleEndian.Uint16(typeHdr[0:2])
					if typeID == 0 {
						break
					}
					if pos+8 > size {
						break
					}
					if n, err := readAtExact(r, typeHdr[:], pos); err != nil || n < 8 {
						break
					}
					count := int(binary.LittleEndian.Uint16(typeHdr[2:4]))
					pos += 8
					for j := 0; j < count && j < 4096 && pos+12 <= size; j++ {
						if n, err := readAtExact(r, resEnt[:], pos); err != nil || n < 12 {
							break
						}
						rOff := int64(binary.LittleEndian.Uint16(resEnt[0:2]))
						rLen := int64(binary.LittleEndian.Uint16(resEnt[2:4]))
						if rOff > 0 {
							rEnd := (rOff + rLen) << resShift
							if rEnd <= size && rEnd > maxEnd {
								maxEnd = rEnd
							}
						}
						pos += 12
					}
				}
			}
		}
	}

	if maxEnd <= neOff {
		return 0, false
	}
	return maxEnd, true
}

// executableInfo inspects r (of length size) and path to determine whether the
// stream is a DOS/Win16/PE executable (or .COM file) and where its executable
// image ends.
func executableInfo(r io.ReaderAt, size int64, path string) (bool, int64) {
	if r != nil && size >= 6 {
		var mz [64]byte
		readLen := len(mz)
		if size < int64(readLen) {
			readLen = int(size)
		}
		if n, err := readAtExact(r, mz[:readLen], 0); err == nil && n >= 6 && hasMZMagic(mz[:n]) {
			if n >= 64 {
				if end, ok := peOrNEImageEnd(r, size, mz[:n]); ok {
					return true, end
				}
			}
			if mzSize, ok := parseDOSMZSize(mz[:n]); ok && mzSize <= size {
				return true, mzSize
			}
		}
	}

	if strings.EqualFold(filepath.Ext(path), ".com") {
		return true, 0
	}
	return false, 0
}

// ExecutableOverlayOffsets returns exact post-image overlay offsets (strictly
// between 0 and size) for PE, Win16 NE, and DOS MZ executables. Returns nil if
// the stream is not an MZ/NE/PE executable or has no trailing overlay data.
func ExecutableOverlayOffsets(r io.ReaderAt, size int64) []int64 {
	if r == nil || size < 64 {
		return nil
	}
	var mz [64]byte
	if n, err := readAtExact(r, mz[:], 0); err != nil || n < 64 || !hasMZMagic(mz[:n]) {
		return nil
	}
	if end, ok := peOrNEImageEnd(r, size, mz[:]); ok {
		if end > 0 && end < size {
			return []int64{end}
		}
		return nil
	}
	if mzSize, ok := parseDOSMZSize(mz[:]); ok && mzSize > 0 && mzSize < size {
		return []int64{mzSize}
	}
	return nil
}
