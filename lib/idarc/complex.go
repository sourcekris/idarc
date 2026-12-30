package idarc

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
)

// CheckAnySign checks for pattern at a specific 0-indexed absolute file offset
// using the Detector's reader (never opening d.Path directly).
func (d *Detector) CheckAnySign(offset int64, pattern []byte) bool {
	if offset < 0 || len(pattern) == 0 {
		return false
	}
	r, size, closer := d.openFullReader()
	if closer != nil {
		defer closer.Close()
	}
	return checkSignAt(r, size, offset, pattern, false)
}

func checkSignAt(r io.ReaderAt, size, offset int64, pattern []byte, foldASCII bool) bool {
	if r == nil || offset < 0 || len(pattern) == 0 || offset+int64(len(pattern)) > size {
		return false
	}
	var stackBuf [64]byte
	var buf []byte
	if len(pattern) <= len(stackBuf) {
		buf = stackBuf[:len(pattern)]
	} else {
		buf = make([]byte, len(pattern))
	}
	n, err := readAtExact(r, buf, offset)
	if err != nil || n < len(pattern) {
		return false
	}
	if foldASCII {
		return strings.EqualFold(string(buf), string(pattern))
	}
	return bytes.Equal(buf, pattern)
}

func hasExecutableHeader(r io.ReaderAt, size int64) bool {
	if r == nil || size < 2 {
		return false
	}
	var hdr [2]byte
	n, err := readAtExact(r, hdr[:], 0)
	return err == nil && n == 2 && hasMZMagic(hdr[:])
}

// ArjWinSfxPacked checks for an ARJ Win32 self-extracting executable signature.
func (d *Detector) ArjWinSfxPacked() bool {
	r, size, closer := d.openFullReader()
	if closer != nil {
		defer closer.Close()
	}
	return isArjWinSfx(r, size)
}

func isArjWinSfx(r io.ReaderAt, size int64) bool {
	return hasExecutableHeader(r, size) && checkSignAt(r, size, 900, []byte("ARJSFX"), true)
}

// ArjDOSSfxPacked checks for ARJ DOS/OS2 self-extracting executable signatures
// at all offsets from the original IDArc detector.
func (d *Detector) ArjDOSSfxPacked() bool {
	r, size, closer := d.openFullReader()
	if closer != nil {
		defer closer.Close()
	}
	return isArjDOSSfx(r, size)
}

func isArjDOSSfx(r io.ReaderAt, size int64) bool {
	if !hasExecutableHeader(r, size) {
		return false
	}
	offsets := [...]int64{85, 208, 225, 262, 567, 663, 664, 900}
	for _, off := range offsets {
		if checkSignAt(r, size, off, []byte("ARJSFX"), true) {
			return true
		}
	}
	return false
}

// detectTier3Executable runs SFX scanning (including PE .rsrc CABs and legacy
// DOS/Win16/Win32 SFX stubs) followed by DOS EXE-packer checks. It runs even
// when d.IDStr is empty (non-overlay executables).
func (d *Detector) detectTier3Executable(r io.ReaderAt, size int64) DetectionResult {
	// 1. System-package SFX scanning (7z, RAR, CAB, NSIS, Inno Setup, ARJ, PE .rsrc CAB).
	overlays := ExecutableOverlayOffsets(r, size)
	if typ, _, _, ok := DetectSystemSFX(r, size, overlays); ok {
		return DetectionResult{Type: typ}
	}

	// Only run legacy MZ/COM SFX and EXE-packer probes on actual MZ executables
	// (or .com files for Diet).
	isMZ := hasExecutableHeader(r, size)

	if isMZ {
		// 2. Legacy SFX stubs (checked before EXE packers so SFXes packed with
		// WWPack/UCEXE/PKLite are reported as their archive format, not stub packer).
		if isArjWinSfx(r, size) || isArjDOSSfx(r, size) {
			res := DetectionResult{Type: ARJ}
			if strings.EqualFold(filepath.Ext(d.Path), ".srj") {
				res.Type = SARJ
			}
			return res
		}
		if checkSignAt(r, size, 0x3AF, []byte("InstallShield Self"), false) {
			return DetectionResult{Type: InstallShield}
		}
		if checkSignAt(r, size, 100, []byte("Collis\x00\x00SFX"), false) {
			return DetectionResult{Type: CompackSfx}
		}
		if checkSignAt(r, size, 1124, []byte("DzipSfx"), false) {
			return DetectionResult{Type: DZip}
		}
		if checkSignAt(r, size, 6, []byte("LHarc's SFX"), false) || checkSignAt(r, size, 38, []byte("LHarc's SFX"), false) {
			return DetectionResult{Type: LZH}
		}
		if checkSignAt(r, size, 32, []byte("SFX by LARC"), false) {
			return DetectionResult{Type: LZS}
		}
		if checkSignAt(r, size, 5, []byte("$ARX"), false) || checkSignAt(r, size, 37, []byte("$ARX"), false) {
			return DetectionResult{Type: ARX}
		}
		if checkSignAt(r, size, 19968, []byte("ZZ0"), false) {
			return DetectionResult{Type: ZZip}
		}
		if isValidDWC(r, size) {
			return DetectionResult{Type: DWC}
		}

		// 3. DOS EXE packers (strictly MZ-guarded).
		if checkSignAt(r, size, 32, []byte("AIN"), false) {
			return DetectionResult{Type: AINEXE}
		}
		if checkSignAt(r, size, 28, []byte("UC2X"), false) {
			return DetectionResult{Type: UCEXE}
		}
		if checkSignAt(r, size, 48, []byte("aPKG"), false) {
			return DetectionResult{Type: aPackage}
		}
		if checkSignAt(r, size, 28, []byte("WWP"), false) {
			return DetectionResult{Type: WWPack}
		}
		if isValidDietEXE(r, size) {
			return DetectionResult{Type: Diet}
		}
		if size > 330 {
			if checkSignAt(r, size, 28, []byte("LZ"), false) {
				return DetectionResult{Type: LZExe}
			}
			if checkSignAt(r, size, 30, []byte("PK"), false) || checkSignAt(r, size, 46, []byte("PK"), false) {
				return DetectionResult{Type: PKLite}
			}
			if checkSignAt(r, size, 28, []byte("tz"), false) {
				return DetectionResult{Type: TinyProg}
			}
		}
	} else if isValidDietStream(r, size, true) || isDietPacked(r, size) {
		// Diet can also pack DOS .COM and raw data files.
		return DetectionResult{Type: Diet}
	}

	return DetectionResult{Type: Invalid}
}

func isDietPacked(r io.ReaderAt, size int64) bool {
	if r == nil || size <= 330 {
		return false
	}
	var b [0x70]byte
	n, err := readAtExact(r, b[:], 0)
	if err != nil || n < 0x6F {
		return false
	}
	if b[0] == 0x0B && b[1] == 0x0E && bytes.Equal(b[0x23:0x26], []byte("dlz")) {
		return true
	}
	if b[0] == 0xF9 && b[1] == 0x9C && bytes.Equal(b[0x41:0x44], []byte("dlz")) {
		return true
	}
	if b[0] == 0x9D && b[1] == 0x89 && bytes.Equal(b[0x57:0x5A], []byte("dlz")) {
		return true
	}
	if b[0x12] == 0x9D && b[0x13] == 0x89 {
		if bytes.Equal(b[0x57:0x5A], []byte("dlz")) ||
			bytes.Equal(b[0x6B:0x6E], []byte("dlz")) ||
			bytes.Equal(b[0x6C:0x6F], []byte("dlz")) {
			return true
		}
	}
	return false
}
