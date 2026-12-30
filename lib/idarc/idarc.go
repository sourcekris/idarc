package idarc

import (
	"bytes"
	"io"
	"os"
)

const (
	idStrMaxLen      = 255
	smallFileMaxBuf  = 64 * 1024
	cachedWindowSize = 4096
	cachedTailSize   = 512
)

// DetectionResult holds the identified archive type and optional header flags.
type DetectionResult struct {
	Type           ArchiveType
	MultipleVolume bool
	AV             bool
}

// Detector holds file metadata, header bytes, and an optional random-access
// reader used to identify an archive format.
type Detector struct {
	Path   string
	IDStr  []byte // Up to 255 bytes starting at Offset (after EXE stub, if any)
	Size   int64
	Offset int64
	Reader io.ReaderAt // Optional random-access reader for deep-offset/EOF/SFX detection

	hasFullFile bool         // True when constructed by NewDetector / NewDetectorFromReader / IdentifyFile
	cache       *windowCache // Cached head/overlay/tail windows for large files opened via NewDetector(path)
}

type cachedSlice struct {
	off  int64
	data []byte
}

// windowCache stores small slices (head, overlay, tail) of a large file so
// legacy NewDetector(path) callers never leak open file descriptors and avoid
// reopening the file for header/overlay/EOF detection.
type windowCache struct {
	size    int64
	windows []cachedSlice
}

func (c *windowCache) readAtCached(p []byte, off int64) (int, bool) {
	if c == nil || off < 0 || off >= c.size {
		return 0, false
	}
	end := off + int64(len(p))
	if end > c.size {
		end = c.size
	}
	want := end - off
	for _, w := range c.windows {
		wEnd := w.off + int64(len(w.data))
		if off >= w.off && off+want <= wEnd {
			n := copy(p, w.data[off-w.off:off-w.off+want])
			return n, true
		}
	}
	return 0, false
}

// lazyFileReader serves reads from cache first and opens path at most once if
// a deep-offset or SFX probe requires bytes outside the cached windows.
type lazyFileReader struct {
	cache  *windowCache
	path   string
	size   int64
	file   *os.File
	opened bool
	failed bool
}

func (l *lazyFileReader) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if off < 0 || off >= l.size {
		return 0, io.EOF
	}
	if n, ok := l.cache.readAtCached(p, off); ok {
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
	if !l.opened {
		l.opened = true
		if l.path == "" {
			l.failed = true
			return 0, io.EOF
		}
		f, fi, err := openRegularFile(l.path)
		if err != nil {
			l.failed = true
			return 0, err
		}
		l.file = f
		if fi.Size() < l.size {
			l.size = fi.Size()
		}
	}
	if l.failed || l.file == nil {
		return 0, io.EOF
	}
	return l.file.ReadAt(p, off)
}

func (l *lazyFileReader) Close() error {
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

// IdentifyFile opens path once (rejecting non-regular files such as directories
// or FIFOs), identifies its archive format, and closes the file deterministically.
func IdentifyFile(path string) (DetectionResult, error) {
	f, fi, err := openRegularFile(path)
	if err != nil {
		return DetectionResult{Type: Invalid}, err
	}
	defer f.Close()

	d := NewDetectorFromReader(f, fi.Size(), path)
	return d.Detect(), nil
}

// IdentifyReader identifies the archive format of an io.ReaderAt stream.
func IdentifyReader(r io.ReaderAt, size int64, path string) DetectionResult {
	return NewDetectorFromReader(r, size, path).Detect()
}

// NewDetectorFromReader creates a Detector backed by an existing io.ReaderAt,
// avoiding reopening files on disk and enabling PE/NE/MZ overlay, deep-offset,
// EOF, and SFX probes.
func NewDetectorFromReader(r io.ReaderAt, size int64, path string) *Detector {
	d := &Detector{
		Path:        path,
		Size:        size,
		Reader:      r,
		hasFullFile: true,
	}
	if r == nil || size <= 0 {
		return d
	}

	if isEx, imgEnd := executableInfo(r, size, path); isEx && imgEnd > 0 {
		if imgEnd >= size {
			d.Offset = size
			d.IDStr = []byte{}
			return d
		}
		d.Offset = imgEnd
	}

	rem := size - d.Offset
	if rem > 0 {
		bufLen := int64(idStrMaxLen)
		if rem < bufLen {
			bufLen = rem
		}
		buf := make([]byte, bufLen)
		if n, err := readAtExact(r, buf, d.Offset); err == nil && n > 0 {
			d.IDStr = buf[:n]
		}
	}
	return d
}

// NewDetector opens path once, verifies it is a regular file, computes any
// executable overlay offset, and prepares a Detector without leaking an open
// file descriptor. Prefer IdentifyFile or NewDetectorFromReader for new code.
func NewDetector(path string) (*Detector, error) {
	f, fi, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	size := fi.Size()
	if size <= smallFileMaxBuf {
		buf := make([]byte, size)
		if size > 0 {
			n, readErr := readAtExact(f, buf, 0)
			if readErr != nil {
				return nil, readErr
			}
			buf = buf[:n]
		}
		return NewDetectorFromReader(bytes.NewReader(buf), int64(len(buf)), path), nil
	}

	d := &Detector{
		Path:        path,
		Size:        size,
		hasFullFile: true,
	}

	if isEx, imgEnd := executableInfo(f, size, path); isEx && imgEnd > 0 {
		if imgEnd >= size {
			d.Offset = size
			d.IDStr = []byte{}
		} else {
			d.Offset = imgEnd
		}
	}

	// Capture bounded head, overlay, and tail windows so Detect() handles nearly
	// all formats without reopening path, while holding zero open FDs.
	wc := &windowCache{size: size}
	addWin := func(off int64, length int64) []byte {
		if off < 0 || off >= size || length <= 0 {
			return nil
		}
		if off+length > size {
			length = size - off
		}
		buf := make([]byte, length)
		n, readErr := readAtExact(f, buf, off)
		if readErr != nil || n == 0 {
			return nil
		}
		buf = buf[:n]
		wc.windows = append(wc.windows, cachedSlice{off: off, data: buf})
		return buf
	}

	headBuf := addWin(0, cachedWindowSize)
	if d.Offset == 0 {
		if len(headBuf) > idStrMaxLen {
			d.IDStr = headBuf[:idStrMaxLen]
		} else if len(headBuf) > 0 {
			d.IDStr = headBuf
		}
	} else if d.Offset < size {
		ovBuf := addWin(d.Offset, cachedWindowSize)
		if len(ovBuf) > idStrMaxLen {
			d.IDStr = ovBuf[:idStrMaxLen]
		} else if len(ovBuf) > 0 {
			d.IDStr = ovBuf
		}
	}
	if size > cachedWindowSize {
		tailOff := size - cachedTailSize
		if tailOff < 0 {
			tailOff = 0
		}
		addWin(tailOff, size-tailOff)
	}
	d.cache = wc
	return d, nil
}

// openFullReader returns an io.ReaderAt covering the full file (from offset 0)
// and an optional io.Closer that must be closed by the caller.
func (d *Detector) openFullReader() (io.ReaderAt, int64, io.Closer) {
	if d.Reader != nil {
		if d.hasFullFile || d.Offset == 0 {
			size := d.Size
			if size <= 0 {
				size = int64(len(d.IDStr))
			}
			return d.Reader, size, nil
		}
		// Manually constructed Detector with Offset > 0 where Reader only holds
		// the post-overlay slice (e.g. goExtract's idarc_bridge.go).
		return nil, 0, nil
	}
	if d.cache != nil {
		l := &lazyFileReader{cache: d.cache, path: d.Path, size: d.Size}
		return l, d.Size, l
	}
	if !d.hasFullFile && d.Offset == 0 && len(d.IDStr) > 0 {
		return bytes.NewReader(d.IDStr), int64(len(d.IDStr)), nil
	}
	if d.Path != "" {
		f, fi, err := openRegularFile(d.Path)
		if err == nil {
			size := d.Size
			if size <= 0 || fi.Size() < size {
				size = fi.Size()
			}
			return f, size, f
		}
	}
	return nil, 0, nil
}

// payloadReader returns an io.ReaderAt anchored at the archive payload start
// (Offset for full-file detectors, or 0 for pre-sliced manual Detectors).
func (d *Detector) payloadReader(full io.ReaderAt, fullSize int64) (io.ReaderAt, int64, bool) {
	if d.hasFullFile {
		if d.Offset >= fullSize {
			return nil, 0, false
		}
		if full != nil {
			if d.Offset == 0 {
				return full, fullSize, true
			}
			return io.NewSectionReader(full, d.Offset, fullSize-d.Offset), fullSize - d.Offset, true
		}
		if len(d.IDStr) > 0 {
			return bytes.NewReader(d.IDStr), int64(len(d.IDStr)), false
		}
		return nil, 0, false
	}

	// Manually constructed Detector: IDStr and Reader already start at the payload.
	if d.Reader != nil {
		size := d.Size
		if size <= 0 {
			size = int64(len(d.IDStr))
		}
		// Partial-window callers (such as goExtract passing a 255-byte prefix) may
		// have Size == 255 even when the underlying archive is larger.
		exactSize := size != idStrMaxLen
		return d.Reader, size, exactSize
	}
	if len(d.IDStr) > 0 {
		size := int64(len(d.IDStr))
		return bytes.NewReader(d.IDStr), size, false
	}
	return nil, 0, false
}

// Detect identifies the archive format using a confidence-tiered pipeline:
//
//	Tier 1: High-confidence exact magics, checksummed headers, Crush*, ZIP/GZIP/TGZ,
//	        ARJ, RAR, ACE, 7z, BZip2, LZH/LZS/MAR/PUT, DetectSystem (modern compressors,
//	        filesystems, optical & virtual disk images), structural TAR/LBR/DWC.
//	Tier 2: Structurally hardened legacy & short-magic formats (ARC/PAK/ARC+/HYP, HA,
//	        Codec/NSQ, AIN, SKY, YAC, Arhangel, MSXiE, X1, XPack*, UHARC, etc.).
//	Tier 3: Executable overlay & SFX scanning (DetectSystemSFX, ARJ/InstallShield/
//	        Compack/LHArc/LZS/ARX/DZip/ZZip SFX) and DOS EXE packers (AINEXE, UCEXE,
//	        LZExe, PKLite, Diet, TinyProg, WWPack, aPackage).
func (d *Detector) Detect() DetectionResult {
	if d.Size <= 0 && len(d.IDStr) == 0 {
		return DetectionResult{Type: Invalid}
	}

	fullR, fullSize, closer := d.openFullReader()
	if closer != nil {
		defer closer.Close()
	}

	pr, pSize, exactPayloadSize := d.payloadReader(fullR, fullSize)

	// Tier 1: High-confidence & structural checks on the payload.
	if len(d.IDStr) > 0 {
		if res := d.detectTier1Payload(pr, pSize, exactPayloadSize); res.Type != Invalid {
			return res
		}
	}

	// Tier 1b: System-package, filesystem, and disk-image detection (must precede
	// weak legacy heuristics so boot sectors/payload prefixes don't hijack ISOs,
	// DMGs, VHDs, ext2/3/4, UFS, VDI, NRG, MSI, etc.).
	if fullR != nil && fullSize > 0 {
		if typ, _, ok := DetectSystem(fullR, fullSize); ok {
			return DetectionResult{Type: typ}
		}
		if d.hasFullFile && d.Offset > 0 && d.Offset < fullSize && pr != nil {
			if typ, _, ok := DetectSystem(pr, pSize); ok {
				return DetectionResult{Type: typ}
			}
		}
	} else if pr != nil && pSize > 0 {
		if typ, _, ok := DetectSystem(pr, pSize); ok {
			return DetectionResult{Type: typ}
		}
	}

	// Tier 1c: Structural TAR, LBR, and DWC probes (requiring full payload reader).
	if pr != nil && pSize > 0 {
		if res := d.detectTier1Structural(pr, pSize, exactPayloadSize); res.Type != Invalid {
			return res
		}
	}

	// Tier 2: Structurally hardened legacy & short-magic formats.
	if len(d.IDStr) > 0 {
		if res := d.detectTier2Legacy(pr, pSize, exactPayloadSize); res.Type != Invalid {
			return res
		}
	}

	// Tier 3: Executable SFX scanning (including PE .rsrc CAB and padded overlays)
	// and DOS/Win16 EXE packers (works even when len(d.IDStr) == 0).
	if fullR != nil && fullSize > 0 {
		if res := d.detectTier3Executable(fullR, fullSize); res.Type != Invalid {
			return res
		}
	}

	return DetectionResult{Type: Invalid}
}

// Pos returns the 1-indexed position of pattern in d.IDStr, or 0 if not found.
// Preserved for backwards compatibility with the original Pascal API.
func (d *Detector) Pos(pattern string) int {
	idx := bytes.Index(d.IDStr, []byte(pattern))
	if idx == -1 {
		return 0
	}
	return idx + 1
}

// PosBytes returns the 1-indexed position of pattern in d.IDStr, or 0 if not found.
// Preserved for backwards compatibility with the original Pascal API.
func (d *Detector) PosBytes(pattern []byte) int {
	idx := bytes.Index(d.IDStr, pattern)
	if idx == -1 {
		return 0
	}
	return idx + 1
}
