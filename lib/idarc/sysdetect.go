package idarc

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
)

const (
	sysSFXMaxHeadScanBytes    = 512 * 1024
	sysSFXPostOverlayScanSize = 64 * 1024
)

type systemMagicRule struct {
	typ     ArchiveType
	offset  int64
	pattern []byte
}

var systemMagicRules = []systemMagicRule{
	{typ: SevenZip, offset: 0, pattern: []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}},
	{typ: RAR, offset: 0, pattern: []byte{'R', 'a', 'r', '!', 0x1a, 0x07}},
	{typ: RAR, offset: 0, pattern: []byte{'R', 'E', '~', '^'}},
	{typ: Zstd, offset: 0, pattern: []byte{0x28, 0xb5, 0x2f, 0xfd}},
	{typ: LZ4, offset: 0, pattern: []byte{0x04, 0x22, 0x4d, 0x18}},
	{typ: LZ4, offset: 0, pattern: []byte{0x02, 0x21, 0x4c, 0x18}},
	{typ: MozLZ4, offset: 0, pattern: []byte("mozLz40\x00")},
	{typ: Snappy, offset: 0, pattern: []byte{0xff, 0x06, 0x00, 0x00, 's', 'N', 'a', 'P', 'p', 'Y'}},
	{typ: LZO, offset: 0, pattern: []byte{0x89, 'L', 'Z', 'O', 0x00, 0x0d, 0x0a, 0x1a, 0x0a}},
	{typ: CAB, offset: 0, pattern: []byte("MSCF\x00\x00\x00\x00")},
	{typ: InstallShieldCAB, offset: 0, pattern: []byte("ISc(")},
	{typ: CHM, offset: 0, pattern: []byte("ITSF\x03\x00\x00\x00")},
	{typ: CHM, offset: 0, pattern: []byte("ITSF\x02\x00\x00\x00")},
	{typ: RPM, offset: 0, pattern: []byte{0xed, 0xab, 0xee, 0xdb}},
	{typ: LRZIP, offset: 0, pattern: []byte("LRZI")},
	{typ: RZIP, offset: 0, pattern: []byte("RZIP")},
	{typ: ZPAQ, offset: 0, pattern: []byte("7kSt")},
	{typ: ZPAQ, offset: 0, pattern: []byte("zPQ\x01")},
	{typ: ZPAQ, offset: 0, pattern: []byte("zPQ\x02")},
	{typ: PAR2, offset: 0, pattern: []byte("PAR2\x00PKT")},
	{typ: VHDX, offset: 0, pattern: []byte("vhdxfile")},
	{typ: ARJ, offset: 0, pattern: []byte{0x60, 0xea}},
}

// DetectSystem inspects r for common system-package archives, installers,
// filesystems, and virtual/optical disk images using offset-0 magic bytes,
// deep-offset superblocks, checksum-validated headers, and EOF trailers.
// Returns the matched ArchiveType, detection source tag, and ok=true on match.
func DetectSystem(r io.ReaderAt, size int64) (ArchiveType, string, bool) {
	if size <= 0 {
		return Invalid, "", false
	}

	var head [512]byte
	headLen := len(head)
	if size < int64(headLen) {
		headLen = int(size)
	}
	n, err := r.ReadAt(head[:headLen], 0)
	if err != nil && err != io.EOF && n == 0 {
		return Invalid, "", false
	}
	hb := head[:n]

	// 1. Offset-0 exact magic rules.
	for _, sig := range systemMagicRules {
		end := sig.offset + int64(len(sig.pattern))
		if end <= int64(len(hb)) && bytes.Equal(hb[sig.offset:end], sig.pattern) {
			return sig.typ, "system-magic", true
		}
	}

	if size < 22 {
		return Invalid, "", false
	}

	// 2. Offset-0 structural formats (WIM, SquashFS, CramFS, ROMFS, VMDK, QCOW, VDI, DMG@0, JFFS2, InnoSetup, MSI, shar).
	if len(hb) >= 8 && (bytes.Equal(hb[:8], []byte("MSWIM\x00\x00\x00")) || bytes.Equal(hb[:8], []byte("WLPWM\x00\x00\x00"))) {
		return WIM, "system-magic", true
	}
	if len(hb) >= 32 && (bytes.Equal(hb[:4], []byte("hsqs")) || bytes.Equal(hb[:4], []byte("sqsh"))) {
		var major uint16
		if hb[0] == 'h' {
			major = binary.LittleEndian.Uint16(hb[28:30])
		} else {
			major = binary.BigEndian.Uint16(hb[28:30])
		}
		if major >= 1 && major <= 4 {
			return SquashFS, "system-magic", true
		}
	}
	if isCramFSHeader(hb) {
		return CramFS, "system-magic", true
	}
	if len(hb) >= 16 && bytes.Equal(hb[:8], []byte("-rom1fs-")) {
		fsSize := int64(binary.BigEndian.Uint32(hb[8:12]))
		if fsSize >= 32 && fsSize <= size {
			return ROMFS, "system-magic", true
		}
	}
	if len(hb) >= 8 && bytes.Equal(hb[:4], []byte("KDMV")) {
		if ver := binary.LittleEndian.Uint32(hb[4:8]); ver >= 1 && ver <= 3 {
			return VMDK, "system-magic", true
		}
	}
	if bytes.HasPrefix(hb, []byte("# Disk DescriptorFile")) && bytes.Contains(hb, []byte("CID=")) {
		return VMDK, "system-magic", true
	}
	if len(hb) >= 8 && bytes.Equal(hb[:4], []byte{'Q', 'F', 'I', 0xfb}) {
		if ver := binary.BigEndian.Uint32(hb[4:8]); ver >= 1 && ver <= 3 {
			return QCOW, "system-magic", true
		}
	}
	if len(hb) >= 76 && binary.LittleEndian.Uint32(hb[64:68]) == 0xBEDA107F &&
		binary.LittleEndian.Uint16(hb[70:72]) == 1 {
		return VDI, "system-magic", true
	}
	// Apple UDIF DMG header occasionally placed at offset 0.
	if len(hb) >= 12 && bytes.Equal(hb[:4], []byte("koly")) &&
		binary.BigEndian.Uint32(hb[4:8]) == 4 &&
		binary.BigEndian.Uint32(hb[8:12]) == 512 {
		return DMG, "system-magic", true
	}
	if isJFFS2Node(hb) {
		return JFFS2, "system-magic", true
	}
	if isInnoSetupStream(hb) {
		return InnoSetup, "system-magic", true
	}
	if detectMSI(r, size, hb) {
		return MSI, "system-structural", true
	}
	if isShellArchive(r, size, hb) {
		return Shar, "system-magic", true
	}

	// 3. Deep-offset filesystem & optical disc images: CramFS@512, ext2/3/4, UFS1/2, ISO 9660, UDF, MDF.
	if size >= 544 {
		var off512 [32]byte
		if _, err := r.ReadAt(off512[:], 512); err == nil && isCramFSHeader(off512[:]) {
			return CramFS, "system-offset", true
		}
	}
	if detectExtFS(r, size) {
		return ExtFS, "system-offset", true
	}
	if detectUFS(r, size) {
		return UFS, "system-offset", true
	}
	if typ, ok := detectOpticalDisc(r, size); ok {
		return typ, "system-offset", true
	}

	// 4. EOF-anchored disk images: Apple UDIF DMG ("koly"), Microsoft VHD ("conectix"), Nero NRG ("NER5"/"NERO").
	if size >= 512 {
		var tail [512]byte
		if _, err := r.ReadAt(tail[:], size-512); err == nil {
			if bytes.Equal(tail[:4], []byte("koly")) &&
				binary.BigEndian.Uint32(tail[4:8]) == 4 &&
				binary.BigEndian.Uint32(tail[8:12]) == 512 {
				return DMG, "system-eof", true
			}
			if bytes.Equal(tail[:8], []byte("conectix")) &&
				binary.BigEndian.Uint32(tail[12:16]) == 0x00010000 {
				return VHD, "system-eof", true
			}
			if bytes.Equal(tail[500:504], []byte("NER5")) {
				off := binary.BigEndian.Uint64(tail[504:512])
				if off > 0 && off < uint64(size-12) {
					return NRG, "system-eof", true
				}
			}
			if bytes.Equal(tail[504:508], []byte("NERO")) {
				off := uint64(binary.BigEndian.Uint32(tail[508:512]))
				if off > 0 && off < uint64(size-8) {
					return NRG, "system-eof", true
				}
			}
		}
	}

	return Invalid, "", false
}

// DetectSystemSFX scans bounded post-overlay executable windows (and PE .rsrc
// sections) for structurally validated common system-package SFX payloads
// (7z, RAR, CAB, NSIS, Inno Setup, ARJ). If overlayOffsets is empty, exact
// PE/NE/MZ overlay offsets are computed automatically.
func DetectSystemSFX(r io.ReaderAt, size int64, overlayOffsets []int64) (ArchiveType, string, int64, bool) {
	if size < 64 {
		return Invalid, "", 0, false
	}
	var head [16]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return Invalid, "", 0, false
	}
	if !isSystemSFXStub(head[:]) {
		return Invalid, "", 0, false
	}
	if len(overlayOffsets) == 0 {
		overlayOffsets = systemExecutableOverlays(r, size)
	}

	type scanWindow struct {
		start, end int64
	}
	var windows []scanWindow
	for _, ov := range overlayOffsets {
		if ov > 0 && ov < size {
			end := ov + sysSFXPostOverlayScanSize
			if end > size {
				end = size
			}
			windows = append(windows, scanWindow{start: ov, end: end})
		}
	}
	isMZ := (head[0] == 'M' && head[1] == 'Z') || (head[0] == 'Z' && head[1] == 'M')
	if len(windows) == 0 && !isMZ {
		headEnd := int64(sysSFXMaxHeadScanBytes)
		if headEnd > size {
			headEnd = size
		}
		if headEnd > 1 {
			windows = append(windows, scanWindow{start: 1, end: headEnd})
		}
	}
	if len(windows) == 0 {
		if isMZ {
			return scanPEResourceCAB(r, size)
		}
		return Invalid, "", 0, false
	}

	type sysSFXRule struct {
		typ      ArchiveType
		pattern  []byte
		validate func(off int64) bool
	}
	rules := []sysSFXRule{
		{
			typ: SevenZip, pattern: []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c},
			validate: func(off int64) bool {
				var h [32]byte
				if off+32 > size {
					return false
				}
				if _, err := r.ReadAt(h[:], off); err != nil {
					return false
				}
				if h[6] != 0 {
					return false
				}
				nextOff := binary.LittleEndian.Uint64(h[12:20])
				nextLen := binary.LittleEndian.Uint64(h[20:28])
				rem := uint64(size - (off + 32))
				return nextOff <= rem && nextLen <= rem-nextOff
			},
		},
		{
			typ: RAR, pattern: []byte{'R', 'a', 'r', '!', 0x1a, 0x07},
			validate: func(off int64) bool {
				var h [8]byte
				if off+8 > size {
					return false
				}
				if _, err := r.ReadAt(h[:], off); err != nil {
					return false
				}
				return h[6] == 0x00 || (h[6] == 0x01 && h[7] == 0x00)
			},
		},
		{
			typ: CAB, pattern: []byte("MSCF\x00\x00\x00\x00"),
			validate: func(off int64) bool {
				return validateCABAt(r, size, off)
			},
		},
		{
			typ: NullSoftInstaller, pattern: []byte{0xef, 0xbe, 0xad, 0xde, 'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't'},
			validate: func(off int64) bool {
				if off < 4 || off+24 > size {
					return false
				}
				var h [28]byte
				if _, err := r.ReadAt(h[:], off-4); err != nil {
					return false
				}
				hdrLen := int64(binary.LittleEndian.Uint32(h[20:24]))
				archLen := int64(binary.LittleEndian.Uint32(h[24:28]))
				return hdrLen > 0 && archLen > hdrLen
			},
		},
		{
			typ: InnoSetup, pattern: []byte("Inno Setup Setup Data"),
			validate: func(off int64) bool {
				return off+32 <= size
			},
		},
		{
			typ: InnoSetup, pattern: []byte("rDlPtS02"),
			validate: func(off int64) bool {
				return off+12 <= size
			},
		},
		{
			typ: ARJ, pattern: []byte{0x60, 0xea},
			validate: func(off int64) bool {
				if off+38 > size {
					return false
				}
				var lead [4]byte
				if _, err := r.ReadAt(lead[:], off); err != nil {
					return false
				}
				hdrSize := int(binary.LittleEndian.Uint16(lead[2:4]))
				if hdrSize < 30 || hdrSize > 2600 || off+4+int64(hdrSize)+4 > size {
					return false
				}
				buf := make([]byte, hdrSize+4)
				if _, err := r.ReadAt(buf, off+4); err != nil {
					return false
				}
				wantCRC := binary.LittleEndian.Uint32(buf[hdrSize : hdrSize+4])
				return crc32.ChecksumIEEE(buf[:hdrSize]) == wantCRC
			},
		},
	}

	for _, w := range windows {
		winLen := w.end - w.start
		if winLen <= 0 {
			continue
		}
		buf := make([]byte, winLen)
		if _, err := r.ReadAt(buf, w.start); err != nil && err != io.EOF {
			continue
		}
		for _, rule := range rules {
			searchPos := 0
			for searchPos < len(buf) {
				idx := bytes.Index(buf[searchPos:], rule.pattern)
				if idx < 0 {
					break
				}
				hit := searchPos + idx
				searchPos = hit + 1
				candOff := w.start + int64(hit)
				if rule.validate(candOff) {
					return rule.typ, "system-magic+sfx", candOff, true
				}
			}
		}
	}

	if isMZ {
		if typ, src, off, ok := scanPEResourceCAB(r, size); ok {
			return typ, src, off, true
		}
	}
	return Invalid, "", 0, false
}

func (d *Detector) detectSystemFallback() ArchiveType {
	r := d.Reader
	size := d.Size
	var f *os.File
	if r == nil && d.Path != "" {
		var err error
		f, err = os.Open(d.Path)
		if err == nil {
			defer f.Close()
			r = f
			if size <= 0 {
				if fi, statErr := f.Stat(); statErr == nil {
					size = fi.Size()
				}
			}
		}
	}
	if r == nil {
		if len(d.IDStr) == 0 {
			return Invalid
		}
		r = bytes.NewReader(d.IDStr)
		size = int64(len(d.IDStr))
	}

	if typ, _, ok := DetectSystem(r, size); ok {
		return typ
	}
	overlays := systemExecutableOverlays(r, size)
	for _, ov := range overlays {
		if ov > 0 && ov < size {
			sr := io.NewSectionReader(r, ov, size-ov)
			if typ, _, ok := DetectSystem(sr, size-ov); ok {
				return typ
			}
		}
	}
	if typ, _, _, ok := DetectSystemSFX(r, size, overlays); ok {
		return typ
	}
	return Invalid
}

func isCramFSHeader(b []byte) bool {
	if len(b) < 32 {
		return false
	}
	le := binary.LittleEndian.Uint32(b[0:4]) == 0x28cd3d45
	be := binary.BigEndian.Uint32(b[0:4]) == 0x28cd3d45
	return (le || be) && bytes.Equal(b[16:32], []byte("Compressed ROMFS"))
}

func isJFFS2Node(b []byte) bool {
	if len(b) < 12 {
		return false
	}
	var nodetype uint16
	var totlen, wantCRC uint32
	switch {
	case b[0] == 0x85 && b[1] == 0x19:
		nodetype = binary.LittleEndian.Uint16(b[2:4])
		totlen = binary.LittleEndian.Uint32(b[4:8])
		wantCRC = binary.LittleEndian.Uint32(b[8:12])
	case b[0] == 0x19 && b[1] == 0x85:
		nodetype = binary.BigEndian.Uint16(b[2:4])
		totlen = binary.BigEndian.Uint32(b[4:8])
		wantCRC = binary.BigEndian.Uint32(b[8:12])
	default:
		return false
	}
	switch nodetype {
	case 0xE001, 0xE002, 0x2003, 0x2004, 0xC001, 0xE008, 0xE009:
	default:
		return false
	}
	if totlen < 12 || totlen > 1<<20 {
		return false
	}
	gotCRC := ^crc32.Update(0xffffffff, crc32.IEEETable, b[:8])
	return gotCRC == wantCRC
}

func isInnoSetupStream(hb []byte) bool {
	if len(hb) < 10 || !bytes.Equal(hb[:4], []byte{'z', 'l', 'b', 0x1a}) {
		return false
	}
	if hb[4] == 0x78 && (hb[5] == 0x01 || hb[5] == 0x5e || hb[5] == 0x9c || hb[5] == 0xda) {
		return true
	}
	if bytes.Equal(hb[4:7], []byte("BZh")) && hb[7] >= '1' && hb[7] <= '9' {
		return true
	}
	if hb[4] < 225 {
		dict := binary.LittleEndian.Uint32(hb[5:9])
		if dict >= 4096 && dict <= 1<<28 && (dict&(dict-1)) == 0 {
			return true
		}
	}
	return false
}

func detectMSI(r io.ReaderAt, size int64, hb []byte) bool {
	oleMagic := []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}
	if len(hb) < 64 || !bytes.Equal(hb[:8], oleMagic) {
		return false
	}
	shift := binary.LittleEndian.Uint16(hb[30:32])
	if shift != 9 && shift != 12 {
		return false
	}
	secSize := int64(1) << shift
	firstDirSec := int64(binary.LittleEndian.Uint32(hb[48:52]))
	dirOff := (firstDirSec + 1) * secSize
	if dirOff < secSize || dirOff+128 > size {
		return false
	}
	var root [128]byte
	if _, err := r.ReadAt(root[:], dirOff); err != nil {
		return false
	}
	if root[66] != 5 {
		return false
	}
	clsid := root[80:96]
	msiSuffix := []byte{0x10, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}
	if !bytes.Equal(clsid[1:16], msiSuffix) {
		return false
	}
	return clsid[0] == 0x84 || clsid[0] == 0x82 || clsid[0] == 0x86
}

func isShellArchive(r io.ReaderAt, size int64, hb []byte) bool {
	if len(hb) < 24 || bytes.IndexByte(hb, 0) >= 0 {
		return false
	}
	scanLen := int64(4096)
	if size < scanLen {
		scanLen = size
	}
	buf := hb
	if scanLen > int64(len(hb)) {
		buf = make([]byte, scanLen)
		n, err := r.ReadAt(buf, 0)
		if err != nil && err != io.EOF && n == 0 {
			return false
		}
		buf = buf[:n]
		if bytes.IndexByte(buf, 0) >= 0 {
			return false
		}
	}
	return bytes.Contains(buf, []byte("# This is a shell archive")) ||
		bytes.Contains(buf, []byte(`: "This is a shell archive`)) ||
		bytes.Contains(buf, []byte("# To unbundle, sh this file")) ||
		bytes.Contains(buf, []byte("# This is a shar archive"))
}

func detectExtFS(r io.ReaderAt, size int64) bool {
	if size < 2048 {
		return false
	}
	var sb [128]byte
	if _, err := r.ReadAt(sb[:], 1024); err != nil {
		return false
	}
	if binary.LittleEndian.Uint16(sb[56:58]) != 0xEF53 {
		return false
	}
	inodes := binary.LittleEndian.Uint32(sb[0:4])
	blocks := binary.LittleEndian.Uint32(sb[4:8])
	logBlockSize := binary.LittleEndian.Uint32(sb[24:28])
	blocksPerGroup := binary.LittleEndian.Uint32(sb[32:36])
	inodesPerGroup := binary.LittleEndian.Uint32(sb[40:44])
	return inodes > 0 && blocks > 0 && logBlockSize <= 6 && blocksPerGroup > 0 && inodesPerGroup > 0
}

func detectUFS(r io.ReaderAt, size int64) bool {
	type ufsCand struct {
		sbOff int64
		magic uint32
	}
	cands := []ufsCand{
		{8192, 0x00011954},
		{65536, 0x19540119},
		{262144, 0x19540119},
	}
	var bsizeBuf [4]byte
	var magicBuf [4]byte
	for _, c := range cands {
		if c.sbOff+1376 > size {
			continue
		}
		if _, err := r.ReadAt(magicBuf[:], c.sbOff+1372); err != nil {
			continue
		}
		le := binary.LittleEndian.Uint32(magicBuf[:]) == c.magic
		be := binary.BigEndian.Uint32(magicBuf[:]) == c.magic
		if !le && !be {
			continue
		}
		if _, err := r.ReadAt(bsizeBuf[:], c.sbOff+48); err != nil {
			continue
		}
		var bsize uint32
		if le {
			bsize = binary.LittleEndian.Uint32(bsizeBuf[:])
		} else {
			bsize = binary.BigEndian.Uint32(bsizeBuf[:])
		}
		if bsize >= 4096 && bsize <= 65536 && (bsize&(bsize-1)) == 0 {
			return true
		}
	}
	return false
}

func detectOpticalDisc(r io.ReaderAt, size int64) (ArchiveType, bool) {
	if size >= 0x8007 {
		var buf [7]byte
		for _, off := range []int64{0x8000, 0x8800, 0x9000} {
			if off+7 > size {
				break
			}
			if _, err := r.ReadAt(buf[:], off); err != nil {
				continue
			}
			if bytes.Equal(buf[1:6], []byte("CD001")) && buf[6] == 0x01 && (buf[0] <= 3 || buf[0] == 0xFF) {
				return ISO9660, true
			}
			if buf[0] == 0x00 && buf[6] == 0x01 &&
				(bytes.Equal(buf[1:6], []byte("BEA01")) || bytes.Equal(buf[1:6], []byte("NSR02")) || bytes.Equal(buf[1:6], []byte("NSR03"))) {
				return UDF, true
			}
		}
	}

	syncHdr := []byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00}
	for _, stride := range []int64{2352, 2448} {
		rawSec16 := 16 * stride
		if size < rawSec16+32 {
			continue
		}
		var sec [32]byte
		if _, err := r.ReadAt(sec[:], rawSec16); err != nil {
			continue
		}
		if bytes.Equal(sec[:12], syncHdr) {
			if (bytes.Equal(sec[17:22], []byte("CD001")) && sec[22] == 0x01) ||
				(bytes.Equal(sec[25:30], []byte("CD001")) && sec[30] == 0x01) {
				if stride == 2448 {
					return MDF, true
				}
				return ISO9660, true
			}
		}
	}
	return Invalid, false
}

func isSystemSFXStub(head []byte) bool {
	if len(head) < 8 {
		return false
	}
	if (head[0] == 'M' && head[1] == 'Z') || (head[0] == 'Z' && head[1] == 'M') {
		return true
	}
	if head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F' {
		return true
	}
	if head[0] == 0x00 && head[1] == 0x00 && head[2] == 0x03 && head[3] == 0xf3 {
		return true
	}
	if head[0] == 0x60 && head[1] == 0x1a {
		return true
	}
	if head[0] == 'H' && head[1] == 'U' {
		return true
	}
	if head[0] == 0xeb || head[0] == 0xe9 {
		return true
	}
	return false
}

func systemExecutableOverlays(r io.ReaderAt, size int64) []int64 {
	if size < 64 {
		return nil
	}
	var mz [64]byte
	if _, err := r.ReadAt(mz[:], 0); err != nil {
		return nil
	}
	if !((mz[0] == 'M' && mz[1] == 'Z') || (mz[0] == 'Z' && mz[1] == 'M')) {
		return nil
	}
	peOff := int64(binary.LittleEndian.Uint32(mz[60:64]))
	if peOff >= 64 && peOff+24 <= size {
		var peHdr [24]byte
		if _, err := r.ReadAt(peHdr[:], peOff); err == nil && string(peHdr[:4]) == "PE\x00\x00" {
			numSec := int(binary.LittleEndian.Uint16(peHdr[6:8]))
			optSize := int64(binary.LittleEndian.Uint16(peHdr[20:22]))
			secOff := peOff + 24 + optSize
			if numSec > 0 && numSec <= 96 && secOff+int64(numSec)*40 <= size {
				var maxEnd int64
				var sec [40]byte
				for i := 0; i < numSec; i++ {
					if _, err := r.ReadAt(sec[:], secOff+int64(i)*40); err != nil {
						break
					}
					end := int64(binary.LittleEndian.Uint32(sec[20:24])) + int64(binary.LittleEndian.Uint32(sec[16:20]))
					if end > maxEnd {
						maxEnd = end
					}
				}
				if maxEnd > 0 && maxEnd < size {
					return []int64{maxEnd}
				}
				return nil
			}
		}
	}
	lastPage := int64(binary.LittleEndian.Uint16(mz[2:4]))
	pages := int64(binary.LittleEndian.Uint16(mz[4:6]))
	if pages > 0 {
		mzSize := pages * 512
		if lastPage != 0 {
			mzSize = (pages-1)*512 + lastPage
		}
		if mzSize > 0 && mzSize < size {
			return []int64{mzSize}
		}
	}
	return nil
}

func validateCABAt(r io.ReaderAt, size, off int64) bool {
	if off+36 > size {
		return false
	}
	var h [36]byte
	if _, err := r.ReadAt(h[:], off); err != nil {
		return false
	}
	cbCab := int64(binary.LittleEndian.Uint32(h[8:12]))
	res2 := binary.LittleEndian.Uint32(h[12:16])
	coffFiles := int64(binary.LittleEndian.Uint32(h[16:20]))
	res3 := binary.LittleEndian.Uint32(h[20:24])
	verMinor, verMajor := h[24], h[25]
	cFolders := binary.LittleEndian.Uint16(h[26:28])
	cFiles := binary.LittleEndian.Uint16(h[28:30])
	return res2 == 0 && res3 == 0 &&
		verMinor == 3 && verMajor == 1 &&
		cbCab > 36 && off+cbCab <= size &&
		coffFiles >= 36 && coffFiles < cbCab &&
		cFolders > 0 && cFiles > 0
}

func scanPEResourceCAB(r io.ReaderAt, size int64) (ArchiveType, string, int64, bool) {
	if size < 64 {
		return Invalid, "", 0, false
	}
	var mz [64]byte
	if _, err := r.ReadAt(mz[:], 0); err != nil {
		return Invalid, "", 0, false
	}
	peOff := int64(binary.LittleEndian.Uint32(mz[60:64]))
	if peOff < 64 || peOff+24 > size {
		return Invalid, "", 0, false
	}
	var peHdr [24]byte
	if _, err := r.ReadAt(peHdr[:], peOff); err != nil || string(peHdr[:4]) != "PE\x00\x00" {
		return Invalid, "", 0, false
	}
	numSec := int(binary.LittleEndian.Uint16(peHdr[6:8]))
	optSize := int64(binary.LittleEndian.Uint16(peHdr[20:22]))
	secOff := peOff + 24 + optSize
	if numSec <= 0 || numSec > 96 || secOff+int64(numSec)*40 > size {
		return Invalid, "", 0, false
	}
	var sec [40]byte
	cabPat := []byte("MSCF\x00\x00\x00\x00")
	for i := 0; i < numSec; i++ {
		if _, err := r.ReadAt(sec[:], secOff+int64(i)*40); err != nil {
			break
		}
		if !bytes.HasPrefix(sec[:8], []byte(".rsrc")) {
			continue
		}
		rawSize := int64(binary.LittleEndian.Uint32(sec[16:20]))
		rawPtr := int64(binary.LittleEndian.Uint32(sec[20:24]))
		if rawPtr <= 0 || rawPtr >= size || rawSize < 36 {
			continue
		}
		scanLen := rawSize
		if scanLen > sysSFXMaxHeadScanBytes {
			scanLen = sysSFXMaxHeadScanBytes
		}
		if rawPtr+scanLen > size {
			scanLen = size - rawPtr
		}
		buf := make([]byte, scanLen)
		if _, err := r.ReadAt(buf, rawPtr); err != nil && err != io.EOF {
			continue
		}
		pos := 0
		for pos < len(buf) {
			idx := bytes.Index(buf[pos:], cabPat)
			if idx < 0 {
				break
			}
			hit := pos + idx
			pos = hit + 1
			candOff := rawPtr + int64(hit)
			if validateCABAt(r, size, candOff) {
				return CAB, "system-magic+rsrc", candOff, true
			}
		}
	}
	return Invalid, "", 0, false
}
