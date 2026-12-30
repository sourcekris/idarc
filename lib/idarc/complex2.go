package idarc

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"path/filepath"
	"strconv"
	"strings"
)

const gzipTarPeekMaxCompressed = 64 * 1024

// DetectComplex runs the legacy/structural payload checks directly.
// Preserved for backwards compatibility; prefer (*Detector).Detect().
func (d *Detector) DetectComplex() DetectionResult {
	fullR, fullSize, closer := d.openFullReader()
	if closer != nil {
		defer closer.Close()
	}
	pr, pSize, exactSize := d.payloadReader(fullR, fullSize)

	if len(d.IDStr) > 0 {
		if res := d.detectTier1Payload(pr, pSize, exactSize); res.Type != Invalid {
			return res
		}
	}
	if pr != nil && pSize > 0 {
		if res := d.detectTier1Structural(pr, pSize, exactSize); res.Type != Invalid {
			return res
		}
	}
	if len(d.IDStr) > 0 {
		if res := d.detectTier2Legacy(pr, pSize, exactSize); res.Type != Invalid {
			return res
		}
	}
	if fullR != nil && fullSize > 0 {
		if res := d.detectTier3Executable(fullR, fullSize); res.Type != Invalid {
			return res
		}
	}
	return DetectionResult{Type: Invalid}
}

// detectTier1Payload runs high-confidence exact-magic and checksum-validated
// detectors on the archive payload (d.IDStr + pr).
func (d *Detector) detectTier1Payload(pr io.ReaderAt, pSize int64, exactSize bool) DetectionResult {
	id := d.IDStr

	// 1. Crush* MUST run before ZIP/ARJ/LZH/ZOO/HA so Crush sub-types are reachable.
	if t := d.detectCrush(pr, pSize, exactSize); t != Invalid {
		return DetectionResult{Type: t}
	}

	// 2. ZIP & PKZip6/BZip2 (including split PK00PK\x03\x04 and empty EOCD PK\x05\x06).
	if t := detectZIP(id); t != Invalid {
		return DetectionResult{Type: t}
	}

	// 3. GZIP / TGZ / Unix compress 4.3 (Type 38 = "GZIP/Comp 4.3", Type 57 = "TGZ").
	if t := detectGZIPOrCompress(id, pr, pSize); t != Invalid {
		return DetectionResult{Type: t}
	}

	// 4. ARJ / SARJ (CRC-32 validated at payload offset 0 or 2, plus MV/AV flags).
	if res, ok := d.detectARJ(pr, pSize); ok {
		return res
	}

	// 5. RAR (v1.4, v1.5–4.x, v5.0, plus MV/AV flags).
	if res, ok := detectRAR(id); ok {
		return res
	}

	// 6. ACE (**ACE** at offset 7 + header type 0, plus MV/AV flags).
	if res, ok := detectACE(id); ok {
		return res
	}

	// 7. 7z (exact 6-byte magic).
	if bytes.HasPrefix(id, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}) {
		return DetectionResult{Type: _7z}
	}

	// 8. BZip2 & BZip (valid block-size digit '1'..'9' + block/empty stream magic).
	if t := detectBZip(id); t != Invalid {
		return DetectionResult{Type: t}
	}

	// 9. LZH / LHark / LZS / PUT / MAR / CAR / ARX / Swag / SAR.
	if t := d.detectLHAStyle(id, pr, pSize, exactSize); t != Invalid {
		return DetectionResult{Type: t}
	}

	// 10. Pattern-constrained & structural stream formats (PFT v2/v3, Diet data/COM, JFIF, DC, DeepFreezer, ASD).
	if isValidPFT(id) {
		return DetectionResult{Type: PFT}
	}
	if isValidDietStream(pr, pSize, exactSize) {
		return DetectionResult{Type: Diet}
	}
	if len(id) >= 10 && id[0] == 0xff && id[1] == 0xd8 && id[2] == 0xff && bytes.Equal(id[6:10], []byte("JFIF")) {
		return DetectionResult{Type: JFIF}
	}
	if len(id) >= 9 && bytes.HasPrefix(id, []byte("<DC-")) && id[8] == '>' {
		return DetectionResult{Type: DC}
	}
	if len(id) >= 5 && bytes.HasPrefix(id, []byte("yz0")) && id[3] >= '1' && id[3] <= '9' && id[4] >= '0' && id[4] <= '9' {
		return DetectionResult{Type: DeepFreezer}
	}
	if len(id) >= 5 && bytes.HasPrefix(id, []byte("ASD")) && id[3] >= '0' && id[3] <= '9' && id[4] >= '0' && id[4] <= '9' {
		return DetectionResult{Type: ASD}
	}

	// 11. High-confidence table signatures (0-indexed, corrected & deduplicated).
	if t := d.matchSignatures(); t != Invalid {
		return DetectionResult{Type: t}
	}

	return DetectionResult{Type: Invalid}
}

// detectTier1Structural checks structural formats that span beyond 255 bytes,
// validate header tables/chains, or reside at EOF (TAR, LBR, CPZ, BSA, DWC, ZAR, RKive, ARG).
func (d *Detector) detectTier1Structural(pr io.ReaderAt, pSize int64, exactSize bool) DetectionResult {
	if detectTAR(pr, pSize) {
		return DetectionResult{Type: TAR}
	}
	if detectLBR(pr, pSize, exactSize) {
		return DetectionResult{Type: LBR}
	}
	if isValidCPZ(pr, pSize, exactSize) {
		return DetectionResult{Type: CPZ}
	}
	if isValidBSA(pr, pSize, exactSize) {
		return DetectionResult{Type: BSN}
	}
	if exactSize {
		if isValidDWC(pr, pSize) {
			return DetectionResult{Type: DWC}
		}
		if isValidZAR(pr, pSize) {
			return DetectionResult{Type: ZAR}
		}
		if isValidRKive(pr, pSize) {
			return DetectionResult{Type: RKive}
		}
		if isValidARG(pr, pSize) {
			return DetectionResult{Type: ARG}
		}
	}
	return DetectionResult{Type: Invalid}
}

// detectTier2Legacy runs structurally validated legacy & short-magic detectors
// AFTER high-confidence magics and DetectSystem so weak legacy patterns cannot
// hijack modern archives, filesystems, or disk images.
func (d *Detector) detectTier2Legacy(pr io.ReaderAt, pSize int64, exactSize bool) DetectionResult {
	id := d.IDStr

	// 1. ARC / PAK / ARCPlus / HYP (fixed structural validator).
	if t := detectARCFamily(pr, pSize, exactSize); t != Invalid {
		return DetectionResult{Type: t}
	}

	// 2. HA (structural header validation).
	if isValidHA(id, pr, pSize, exactSize) {
		return DetectionResult{Type: HA}
	}

	// 3. Codec (must precede NSQ) & NSQ (CP/M Squeeze: 0x76 0xFF + filename).
	if t := detectCodecOrNSQ(id); t != Invalid {
		return DetectionResult{Type: t}
	}

	// 4. Structurally validated retro formats with 2-byte magics.
	if isValidAIN(pr, pSize, exactSize) {
		return DetectionResult{Type: AIN}
	}
	if isValidSKY(pr, pSize, exactSize) {
		return DetectionResult{Type: SKY}
	}
	if isValidYAC(pr, pSize, exactSize) {
		return DetectionResult{Type: YAC}
	}
	if isValidArhangel(pr, pSize, exactSize) {
		return DetectionResult{Type: Arhangel}
	}
	if isValidMSXiE(pr, pSize, exactSize) {
		return DetectionResult{Type: MSXiE}
	}
	if isValidNaShrink(pr, pSize, exactSize) {
		return DetectionResult{Type: NaShrink}
	}
	if isValidX1(pr, pSize, exactSize) {
		return DetectionResult{Type: X1}
	}
	if isValidQuantum(pr, pSize, exactSize) {
		return DetectionResult{Type: Quantum}
	}

	// 5. XPack family (requires EOF "jm" trailer when full stream is available).
	if exactSize && pSize >= 10 && checkSignAt(pr, pSize, pSize-2, []byte("jm"), false) {
		if bytes.HasPrefix(id, []byte("xpa")) && !bytes.HasPrefix(id, []byte("xpa\x00\x01")) {
			return DetectionResult{Type: XPackData}
		}
		if bytes.HasPrefix(id, []byte("jm")) {
			return DetectionResult{Type: XPackDiskimage}
		}
		if bytes.HasPrefix(id, []byte("\xcd jm")) {
			return DetectionResult{Type: XPackSingleData}
		}
	}

	// 6. InstallIt (5-byte EOF "xxx32").
	if exactSize && pSize >= 16 && checkSignAt(pr, pSize, pSize-5, []byte("xxx32"), false) {
		return DetectionResult{Type: InstallIt}
	}

	// 7. DZip ("DZ" + major/minor version + directory bounds).
	if isValidDZip(pr, pSize, exactSize) {
		return DetectionResult{Type: DZip}
	}

	// 8. Hardened 3-byte magics (rejecting plain ASCII text collisions).
	if len(id) >= 5 && bytes.HasPrefix(id, []byte("UHA")) && id[3] >= 1 && id[3] <= 6 {
		if !exactSize || id[3] != 6 || pSize >= 39 {
			return DetectionResult{Type: UHarc}
		}
	}
	if len(id) >= 4 && bytes.HasPrefix(id, []byte("UHB")) && id[3] <= 0x10 {
		return DetectionResult{Type: UHBC}
	}
	if len(id) >= 4 && bytes.HasPrefix(id, []byte("BOA")) && (id[3] == '2' || id[3] <= 0x0F) {
		return DetectionResult{Type: BOA}
	}
	if len(id) >= 4 && bytes.HasPrefix(id, []byte("UFA")) && (id[3] == 0xC6 || isBinaryHeaderByte(id[3])) {
		return DetectionResult{Type: UFA}
	}
	if len(id) >= 4 && bytes.HasPrefix(id, []byte("777")) && isBinaryHeaderByte(id[3]) {
		return DetectionResult{Type: _777}
	}
	if len(id) >= 6 && bytes.HasPrefix(id, []byte("PSA")) && isBinaryHeaderByte(id[3]) {
		return DetectionResult{Type: PSA}
	}
	if len(id) >= 8 && bytes.Equal(id[1:4], []byte("GTH")) && (id[0] < 0x20 || id[0] >= 0x80) {
		return DetectionResult{Type: Gather}
	}
	if len(id) >= 8 && bytes.HasPrefix(id, []byte("CO\x00")) && !isLikelyPlainASCII(id) {
		return DetectionResult{Type: CMP}
	}
	if len(id) >= 12 && bytes.HasPrefix(id, []byte("\xad6\"")) {
		return DetectionResult{Type: AMGC}
	}
	if len(id) >= 8 && bytes.HasPrefix(id, []byte("\x02AB")) {
		return DetectionResult{Type: ABComp}
	}
	if len(id) >= 8 && bytes.HasPrefix(id, []byte("\x93\xb9\x06")) {
		return DetectionResult{Type: Splint}
	}
	if len(id) >= 4 && bytes.HasPrefix(id, []byte("ZZ0")) && id[3] >= '0' && id[3] <= '9' {
		return DetectionResult{Type: ZZip}
	}
	if len(id) >= 20 && bytes.HasPrefix(id, []byte("7\x04")) && strings.EqualFold(filepath.Ext(d.Path), ".ark") {
		return DetectionResult{Type: QuArk}
	}

	// 9. Extension-gated zero-magic / weak-mask legacy formats.
	ext := filepath.Ext(d.Path)
	if !exactSize && len(id) >= 4 && id[0] != 0 && id[1] == 0 && id[2] == 0 && id[3] == 0 && strings.EqualFold(ext, ".cpz") {
		return DetectionResult{Type: CPZ}
	}
	if len(id) >= 4 && id[0] != 0 && id[1] >= 0x80 && id[1] <= 0x84 && id[2] != 0 && id[3] == 0 && strings.EqualFold(ext, ".acb") {
		return DetectionResult{Type: ACB}
	}
	if strings.EqualFold(ext, ".car") && pSize > 0 {
		return DetectionResult{Type: CARComp}
	}

	return DetectionResult{Type: Invalid}
}

func isBinaryHeaderByte(b byte) bool {
	return b < 0x20 && b != '\t' && b != '\n' && b != '\r'
}

func isLikelyPlainASCII(b []byte) bool {
	n := len(b)
	if n > 64 {
		n = 64
	}
	for i := 0; i < n; i++ {
		c := b[i]
		if c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c <= 0x7E) {
			continue
		}
		return false
	}
	return n > 0
}

// --- Tier 1 Helpers ---

func (d *Detector) detectCrush(pr io.ReaderAt, pSize int64, exactSize bool) ArchiveType {
	id := d.IDStr

	// Uncompressed Crush ("CRUSH v1.x\x0a\x1a\x00" or "CRUSH v<digit>.").
	if len(id) >= 10 && bytes.HasPrefix(id, []byte("CRUSH v")) && id[7] >= '0' && id[7] <= '9' && id[8] == '.' {
		if len(id) < 13 || (id[10] == 0x0a && id[11] == 0x1a && id[12] == 0x00) || (id[9] >= '0' && id[9] <= '9') {
			return CrushUncomp
		}
	}

	if !hasCrushMarker(id) {
		return Invalid
	}

	if bytes.HasPrefix(id, []byte("PK\x03\x04")) {
		return CrushZIP
	}
	if _, ok := validateARJAt(pr, pSize, 0); ok {
		return CrushARJ
	}
	if _, ok := validateARJAt(pr, pSize, 2); ok {
		return CrushARJ
	}
	if len(id) >= 44 && bytes.Equal(id[40:44], []byte(".ARJ")) && (bytes.HasPrefix(id, []byte{0x60, 0xea}) || bytes.Equal(id[2:4], []byte{0x60, 0xea})) {
		return CrushARJ
	}
	if len(id) >= 7 && bytes.Equal(id[2:5], []byte("-lh")) && id[6] == '-' {
		return CrushLZH
	}
	if bytes.HasPrefix(id, []byte("ZOO")) && (len(id) < 24 || bytes.Equal(id[20:24], []byte{0xdc, 0xa7, 0xc4, 0xfd}) || bytes.HasPrefix(id, []byte("ZOO "))) {
		return CrushZOO
	}
	if isValidHA(id, pr, pSize, exactSize) {
		return CrushHA
	}
	return Invalid
}

func hasCrushMarker(id []byte) bool {
	if len(id) >= 40 && bytes.Equal(id[34:40], []byte("CRUSH$")) {
		return true
	}
	if subContainsAt(id, []byte(".CRU"), 23, 38) {
		return true
	}
	if subContainsAt(id, []byte(".cru"), 23, 30) || subContainsAt(id, []byte(".cru"), 81, 88) {
		return true
	}
	return false
}

func subContainsAt(b, pat []byte, minStart, maxStart int) bool {
	if len(b) < minStart+len(pat) {
		return false
	}
	end := maxStart + len(pat)
	if end > len(b) {
		end = len(b)
	}
	return bytes.Contains(b[minStart:end], pat)
}

func detectZIP(id []byte) ArchiveType {
	if bytes.HasPrefix(id, []byte("PK\x03\x04")) {
		// ZIP Local File Header: bytes 8..9 (LE uint16) is compression method; 12 == BZip2.
		if len(id) >= 30 && binary.LittleEndian.Uint16(id[8:10]) == 12 {
			return PKZip6BZip2
		}
		return ZIP
	}
	if bytes.HasPrefix(id, []byte("PK00PK\x03\x04")) {
		if len(id) >= 34 && binary.LittleEndian.Uint16(id[12:14]) == 12 {
			return PKZip6BZip2
		}
		return ZIP
	}
	// Empty ZIP archive (End of Central Directory record only, >= 22 bytes).
	if len(id) >= 22 && bytes.HasPrefix(id, []byte("PK\x05\x06")) {
		disk := binary.LittleEndian.Uint16(id[4:6])
		cdDisk := binary.LittleEndian.Uint16(id[6:8])
		entries := binary.LittleEndian.Uint16(id[10:12])
		cdSize := binary.LittleEndian.Uint32(id[12:16])
		if disk == 0 && cdDisk == 0 && entries == 0 && cdSize == 0 {
			return ZIP
		}
	}
	return Invalid
}

func detectGZIPOrCompress(id []byte, pr io.ReaderAt, pSize int64) ArchiveType {
	// GZIP (RFC 1952): 1f 8b 08 + valid FLG (reserved bits 5..7 must be 0).
	if len(id) >= 10 && id[0] == 0x1f && id[1] == 0x8b && id[2] == 0x08 && (id[3]&0xE0) == 0 {
		if pSize < 18 && len(id) < 18 {
			return Invalid
		}
		if pr != nil && pSize >= 18 {
			peekLim := pSize
			if peekLim > gzipTarPeekMaxCompressed {
				peekLim = gzipTarPeekMaxCompressed
			}
			sr := io.NewSectionReader(pr, 0, peekLim)
			if gz, err := gzip.NewReader(sr); err == nil {
				var tarHdr [512]byte
				n, readErr := io.ReadFull(gz, tarHdr[:])
				_ = gz.Close()
				if n == 512 && (readErr == nil || readErr == io.EOF || readErr == io.ErrUnexpectedEOF) && isTarHeader(tarHdr[:]) {
					return TGZ
				}
			}
		}
		return GZIP
	}

	// Unix compress 4.3 (.Z): 1f 9d + flags (reserved bits 5..6 == 0, bits 0..4 in 9..16).
	if len(id) >= 4 && id[0] == 0x1f && id[1] == 0x9d {
		flg := id[2]
		maxBits := flg & 0x1f
		if (flg&0x60) == 0 && maxBits >= 9 && maxBits <= 16 {
			return GZIP
		}
	}

	return Invalid
}

func (d *Detector) detectARJ(pr io.ReaderAt, pSize int64) (DetectionResult, bool) {
	id := d.IDStr
	var flags byte
	matched := false
	if len(id) >= 4 && id[0] == 0x60 && id[1] == 0xea {
		flags, matched = validateARJAt(pr, pSize, 0)
	}
	if !matched && len(id) >= 6 && id[2] == 0x60 && id[3] == 0xea {
		flags, matched = validateARJAt(pr, pSize, 2)
	}
	if !matched {
		return DetectionResult{Type: Invalid}, false
	}

	res := DetectionResult{
		Type:           ARJ,
		MultipleVolume: (flags & 0x04) != 0,
		AV:             (flags & (0x40 | 0x02)) != 0,
	}
	if strings.EqualFold(filepath.Ext(d.Path), ".srj") {
		res.Type = SARJ
	}
	return res, true
}

func detectRAR(id []byte) (DetectionResult, bool) {
	// RAR 5.0: Rar!\x1a\x07\x01\x00
	if bytes.HasPrefix(id, []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00}) {
		mv, av := parseRAR5Flags(id[8:])
		return DetectionResult{Type: RAR, MultipleVolume: mv, AV: av}, true
	}
	// RAR 1.5–4.x: Rar!\x1a\x07\x00
	if bytes.HasPrefix(id, []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x00}) {
		res := DetectionResult{Type: RAR}
		if len(id) >= 12 && id[9] == 0x73 {
			flags := binary.LittleEndian.Uint16(id[10:12])
			res.MultipleVolume = (flags & 0x0001) != 0
			res.AV = (flags & (0x0004 | 0x0020)) != 0
		}
		return res, true
	}
	// RAR 1.4: RE~^
	if len(id) >= 8 && bytes.HasPrefix(id, []byte("RE~\x5e")) {
		return DetectionResult{Type: RAR}, true
	}
	return DetectionResult{Type: Invalid}, false
}

func readRAR5Vint(b []byte) (val uint64, n int, ok bool) {
	var shift uint
	for i := 0; i < len(b) && i < 10; i++ {
		val |= uint64(b[i]&0x7f) << shift
		if (b[i] & 0x80) == 0 {
			return val, i + 1, true
		}
		shift += 7
	}
	return 0, 0, false
}

func parseRAR5Flags(b []byte) (mv, av bool) {
	// Main header starts with 4-byte CRC32 followed by vints:
	// headerSize, headerType (1 = main), headerFlags, [extraSize], [dataSize], archiveFlags.
	if len(b) < 7 {
		return false, false
	}
	pos := 4
	_, n, ok := readRAR5Vint(b[pos:]) // headerSize
	if !ok {
		return false, false
	}
	pos += n
	hdrType, n, ok := readRAR5Vint(b[pos:])
	if !ok || hdrType != 1 {
		return false, false
	}
	pos += n
	hdrFlags, n, ok := readRAR5Vint(b[pos:])
	if !ok {
		return false, false
	}
	pos += n
	if (hdrFlags & 0x0001) != 0 {
		_, n, ok = readRAR5Vint(b[pos:]) // extraAreaSize
		if !ok {
			return false, false
		}
		pos += n
	}
	if (hdrFlags & 0x0002) != 0 {
		_, n, ok = readRAR5Vint(b[pos:]) // dataSize
		if !ok {
			return false, false
		}
		pos += n
	}
	archFlags, _, ok := readRAR5Vint(b[pos:])
	if !ok {
		return false, false
	}
	return (archFlags & 0x0001) != 0, (archFlags & 0x0004) != 0
}

func detectACE(id []byte) (DetectionResult, bool) {
	if len(id) >= 14 && id[4] == 0x00 && bytes.Equal(id[7:14], []byte("**ACE**")) {
		flags := binary.LittleEndian.Uint16(id[5:7])
		return DetectionResult{
			Type:           ACE,
			MultipleVolume: (flags & 0x0800) != 0,
			AV:             (flags & (0x1000 | 0x4000)) != 0,
		}, true
	}
	return DetectionResult{Type: Invalid}, false
}

func detectBZip(id []byte) ArchiveType {
	if len(id) < 10 || id[0] != 'B' || id[1] != 'Z' {
		return Invalid
	}
	if id[2] == 'h' && id[3] >= '1' && id[3] <= '9' {
		validStream := bytes.Equal(id[4:10], []byte("1AY&SY")) ||
			bytes.Equal(id[4:10], []byte{0x17, 0x72, 0x45, 0x38, 0x50, 0x90})
		if validStream {
			return BZip2
		}
		return Invalid
	}
	// BZip 0.1x/0.21 ("BZ0" + block size '1'..'9') arithmetic-codes its block
	// stream directly after the 4-byte header (no plaintext "1AY&SY" marker).
	if id[2] == '0' && id[3] >= '1' && id[3] <= '9' && !isLikelyPlainASCII(id[4:]) {
		return BZip
	}
	return Invalid
}

func (d *Detector) detectLHAStyle(id []byte, pr io.ReaderAt, pSize int64, exactSize bool) ArchiveType {
	if len(id) < 7 {
		return Invalid
	}
	isCarExt := strings.EqualFold(filepath.Ext(d.Path), ".car")
	// Standard LHA level byte is at offset 20 (0..3). MylesHi! CAR uses a
	// compact 16-byte header where offset 20 lies inside the filename, and ARX
	// places header level 0 at offset 21 (hdr[19]).
	levelOK := len(id) < 21 || id[20] <= 3

	// SAR (" LH0 " / " LH5 " at offset 2).
	if (bytes.Equal(id[2:7], []byte(" LH0 ")) || bytes.Equal(id[2:7], []byte(" LH5 "))) && levelOK {
		return SAR
	}

	// Extensionless structural ARX check (must precede generic LZH "-lh1-").
	if bytes.Equal(id[2:7], []byte("-lh1-")) && isValidARX(pr, pSize, exactSize) {
		return ARX
	}

	if id[2] == '-' && id[6] == '-' && (levelOK || (isCarExt && id[0] >= 16)) {
		tag := string(id[2:7])
		switch tag {
		case "-sw1-":
			return Swag
		case "-TK1-":
			return LZH
		case "-lz0-", "-lz4-", "-lz5-", "-lzs-":
			return LZS
		case "-lh7-":
			return LHark
		case "-lh0-", "-lh1-":
			if strings.EqualFold(filepath.Ext(d.Path), ".arx") {
				return ARX
			}
			if isCarExt {
				return CAR
			}
			return LZH
		case "-lh2-", "-lh3-", "-lh4-", "-lh5-", "-lh6-", "-lhd-", "-pm0-", "-pm1-", "-pm2-":
			if isCarExt {
				return CAR
			}
			return LZH
		default:
			if id[3] == 'a' && id[4] == 'h' && id[5] >= '0' && id[5] <= '9' && levelOK {
				return MAR
			}
			if id[3] == 'l' && id[4] == 'Z' && id[5] >= '0' && id[5] <= '9' && levelOK {
				return PUT
			}
		}
	}
	return Invalid
}

// --- Tier 1c Structural Helpers (TAR, LBR, DWC) ---

func detectTAR(pr io.ReaderAt, pSize int64) bool {
	if pr == nil || pSize < 512 {
		return false
	}
	var hdr [512]byte
	if n, err := readAtExact(pr, hdr[:], 0); err != nil || n < 512 {
		return false
	}
	return isTarHeader(hdr[:])
}

func isTarHeader(hdr []byte) bool {
	if len(hdr) < 512 || hdr[0] == 0 {
		return false
	}

	// Validate filename field (non-empty, no control bytes before NUL).
	for i := 0; i < 100; i++ {
		if hdr[i] == 0 {
			if i == 0 {
				return false
			}
			break
		}
		if hdr[i] < 0x20 {
			return false
		}
	}

	// Parse stored octal checksum at bytes 148..156.
	wantSum, ok := parseTarOctal(hdr[148:156])
	if !ok {
		return false
	}

	var unsignedSum, signedSum int64
	for i := 0; i < 512; i++ {
		b := hdr[i]
		if i >= 148 && i < 156 {
			b = ' '
		}
		unsignedSum += int64(b)
		signedSum += int64(int8(b))
	}
	if wantSum != unsignedSum && wantSum != signedSum {
		return false
	}

	// POSIX ustar or GNU tar magic at offset 257.
	if bytes.Equal(hdr[257:262], []byte("ustar")) {
		return true
	}

	// Classic V7 tar: validate octal mode/size/mtime and typeflag.
	if _, ok := parseTarOctal(hdr[100:108]); !ok {
		return false
	}
	if _, ok := parseTarOctal(hdr[124:136]); !ok {
		return false
	}
	if _, ok := parseTarOctal(hdr[136:148]); !ok {
		return false
	}
	switch hdr[156] {
	case 0, '0', '1', '2', '3', '4', '5', '6', '7', 'g', 'x', 'L', 'K', 'S', 'M', 'D', 'V':
		return true
	default:
		return false
	}
}

func parseTarOctal(field []byte) (int64, bool) {
	s := strings.Trim(string(field), " \x00")
	if s == "" {
		return 0, false
	}
	// Some tools write a NUL terminator followed by trailing padding bytes.
	if idx := strings.IndexByte(s, 0); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 8, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func detectLBR(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 128 {
		return false
	}
	var sec [128]byte
	if n, err := readAtExact(pr, sec[:], 0); err != nil || n < 128 {
		return false
	}
	// LUDEF5 slot 0: active (0x00), 11 ASCII spaces name, index 0, valid dirSectors.
	if sec[0] != 0x00 || !bytes.Equal(sec[1:12], []byte("           ")) {
		return false
	}
	if binary.LittleEndian.Uint16(sec[12:14]) != 0 {
		return false
	}
	dirSectors := int64(binary.LittleEndian.Uint16(sec[14:16]))
	if dirSectors < 1 || dirSectors > 2048 {
		return false
	}
	if exactSize && dirSectors*128 > pSize {
		return false
	}
	// Validate remaining 3 directory slots in sector 0.
	for slot := 1; slot < 4; slot++ {
		ent := sec[slot*32 : (slot+1)*32]
		switch ent[0] {
		case 0xFE, 0xFF:
			continue
		case 0x00:
			hasChar := false
			for i := 1; i < 12; i++ {
				if ent[i] < 0x20 || ent[i] > 0x7E {
					return false
				}
				if ent[i] != ' ' {
					hasChar = true
				}
			}
			if !hasChar {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// --- Tier 2 Legacy Structural Validators ---

// ArcMethod identifies ARC, PAK, ARC+, or HYP archives from the Detector's payload.
func (d *Detector) ArcMethod() ArchiveType {
	fullR, fullSize, closer := d.openFullReader()
	if closer != nil {
		defer closer.Close()
	}
	pr, pSize, exactSize := d.payloadReader(fullR, fullSize)
	return detectARCFamily(pr, pSize, exactSize)
}

func detectARCFamily(pr io.ReaderAt, pSize int64, exactSize bool) ArchiveType {
	if pr == nil || pSize < 23 {
		return Invalid
	}
	var hdr [29]byte
	readLen := len(hdr)
	if pSize < int64(readLen) {
		readLen = int(pSize)
	}
	n, err := readAtExact(pr, hdr[:readLen], 0)
	if err != nil || n < 23 || hdr[0] != 0x1A {
		return Invalid
	}

	// 1. Hyper (.hyp): 0x1A + ("HP"|"ST"|"NM"|"QC"|"MC") + valid 22-byte header + printable name.
	if isValidHYP(pr, pSize, hdr[:n], exactSize) {
		return HYP
	}

	// 2. ARC / PAK / ARC+.
	method := hdr[1]
	isARC := method >= 1 && method <= 9
	isPAK := method == 10 || method == 11
	isARP := method == 0x14
	if !isARC && !isPAK && !isARP {
		return Invalid
	}

	minHdr := 29
	if method == 1 {
		minHdr = 25
	}
	if n < minHdr {
		return Invalid
	}

	// Bytes 2..14: null-terminated DOS 8.3 filename (at least 1 printable char before NUL).
	if hdr[2] < 0x21 || hdr[2] > 0x7E {
		return Invalid
	}
	hasNull := false
	for i := 2; i < 15; i++ {
		if hdr[i] == 0 {
			hasNull = true
			break
		}
		if hdr[i] < 0x20 || hdr[i] > 0x7E {
			return Invalid
		}
	}
	if !hasNull {
		return Invalid
	}

	// Validate MS-DOS date (19..20) and time (21..22); allow all-zero timestamp.
	dosDate := binary.LittleEndian.Uint16(hdr[19:21])
	dosTime := binary.LittleEndian.Uint16(hdr[21:23])
	if dosDate != 0 || dosTime != 0 {
		month := (dosDate >> 5) & 0x0F
		day := dosDate & 0x1F
		hour := (dosTime >> 11) & 0x1F
		minute := (dosTime >> 5) & 0x3F
		sec2 := dosTime & 0x1F
		if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || sec2 > 29 {
			return Invalid
		}
	}

	compSize := int64(binary.LittleEndian.Uint32(hdr[15:19]))
	if exactSize && int64(minHdr)+compSize > pSize {
		return Invalid
	}
	if method == 2 {
		origSize := int64(binary.LittleEndian.Uint32(hdr[25:29]))
		if compSize != origSize {
			return Invalid
		}
	}

	if isARP {
		return ARCPlus
	}
	if isPAK {
		return PAK
	}
	// NoGate PAK signature in unused Name[10..12] (0-indexed header[12..14]) or EOF 0xFE marker.
	if hdr[12] == 0x14 && hdr[13] == 0x15 && hdr[14] == 0x13 {
		return PAK
	}
	if exactSize && pSize >= int64(minHdr)+2 && checkSignAt(pr, pSize, pSize-2, []byte{0xFE}, false) {
		return PAK
	}
	return ARC
}

func isValidHYP(pr io.ReaderAt, pSize int64, hdr []byte, exactSize bool) bool {
	if len(hdr) < 22 || hdr[0] != 0x1A {
		return false
	}
	switch string(hdr[1:3]) {
	case "HP", "ST", "NM", "QC", "MC":
	default:
		return false
	}
	compSize := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	origSize := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	if string(hdr[1:3]) == "ST" && compSize != origSize {
		return false
	}
	nameLen := int(hdr[21])
	if nameLen == 0 || 22+int64(nameLen) > pSize {
		return false
	}
	if exactSize && 22+int64(nameLen)+compSize > pSize {
		return false
	}
	nameBuf := make([]byte, nameLen)
	if n, err := readAtExact(pr, nameBuf, 22); err != nil || n < nameLen {
		return false
	}
	for _, b := range nameBuf {
		if b < 0x20 || b == 0x7F {
			return false
		}
	}
	return true
}

func isValidHA(id []byte, pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if len(id) < 4 || id[0] != 'H' || id[1] != 'A' {
		return false
	}
	count := binary.LittleEndian.Uint16(id[2:4])
	if count == 0 {
		// Empty HA archive is strictly 4 bytes: "HA\x00\x00".
		return exactSize && pSize == 4
	}
	if len(id) < 24 || pSize < 24 {
		return false
	}
	ver := id[4] >> 4
	method := id[4] & 0x0F
	if ver == 0 || ver > 2 {
		return false
	}
	switch method {
	case 0, 1, 2, 0xE, 0xF:
	default:
		return false
	}
	compSize := int64(binary.LittleEndian.Uint32(id[5:9]))
	if exactSize && 24+compSize > pSize {
		return false
	}

	// Bytes 21..: NUL-terminated path + non-empty NUL-terminated printable filename.
	scan := id[21:]
	if pr != nil && len(scan) < 64 && pSize > 21 {
		l := int64(256)
		if pSize-21 < l {
			l = pSize - 21
		}
		tmp := make([]byte, l)
		if n, err := readAtExact(pr, tmp, 21); err == nil && n > 0 {
			scan = tmp[:n]
		}
	}
	pathEnd := bytes.IndexByte(scan, 0)
	if pathEnd < 0 {
		return false
	}
	for i := 0; i < pathEnd; i++ {
		if scan[i] < 0x20 || scan[i] == 0x7F {
			return false
		}
	}
	rest := scan[pathEnd+1:]
	nameEnd := bytes.IndexByte(rest, 0)
	if nameEnd <= 0 {
		return false
	}
	for i := 0; i < nameEnd; i++ {
		if rest[i] < 0x20 || rest[i] == 0x7F {
			return false
		}
	}
	return true
}

func detectCodecOrNSQ(id []byte) ArchiveType {
	// Codec: 0x76 0xFF at offset 0 (with byte 2 in 0x20..0x3F) or offset 4 (with byte 6 in 0x20..0x3F).
	if len(id) >= 8 {
		if id[0] == 0x76 && id[1] == 0xFF && id[2] >= 0x20 && id[2] <= 0x3F && hasPrintableFilenameAt(id, 4) {
			return Codec
		}
		if id[4] == 0x76 && id[5] == 0xFF && id[6] >= 0x20 && id[6] <= 0x3F && hasPrintableFilenameAt(id, 8) {
			return Codec
		}
	}
	// NSQ (CP/M Squeeze): 0x76 0xFF + 2-byte checksum + NUL-terminated printable ASCII filename.
	if len(id) >= 8 && id[0] == 0x76 && id[1] == 0xFF && hasPrintableFilenameAt(id, 4) {
		return NSQ
	}
	return Invalid
}

func hasPrintableFilenameAt(b []byte, off int) bool {
	if off >= len(b) {
		return false
	}
	sub := b[off:]
	max := 64
	if len(sub) < max {
		max = len(sub)
	}
	for i := 0; i < max; i++ {
		if sub[i] == 0 {
			return i >= 1
		}
		if sub[i] < 0x21 || sub[i] > 0x7E {
			return false
		}
	}
	return false
}

func isValidAIN(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 24 {
		return false
	}
	var raw [24]byte
	if n, err := readAtExact(pr, raw[:], 0); err != nil || n < 24 {
		return false
	}
	if raw[0] != 0x21 || raw[2] != 0x00 {
		return false
	}
	method := raw[1] & 0x0F
	access := raw[1] >> 4
	if method < 1 || method > 4 || access > 3 {
		return false
	}
	if raw[3]&^byte(0xC0) != 0 {
		return false
	}
	var sum uint16
	for _, b := range raw[:22] {
		sum += uint16(b)
	}
	if sum^0x5555 != binary.LittleEndian.Uint16(raw[22:24]) {
		return false
	}
	memberPos := int64(binary.LittleEndian.Uint32(raw[14:18]))
	if memberPos < 24 || (exactSize && memberPos > pSize) {
		return false
	}
	return true
}

func isValidSKY(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 12 {
		return false
	}
	var ahdr [12]byte
	if n, err := readAtExact(pr, ahdr[:], 0); err != nil || n < 12 {
		return false
	}
	if binary.LittleEndian.Uint16(ahdr[0:2]) != 0x40BC {
		return false
	}
	if ahdr[2] == 0 || ahdr[2] > 0x22 {
		return false
	}
	commentLen := int64(binary.LittleEndian.Uint16(ahdr[10:12]))
	pos := int64(12) + commentLen
	if pos+2 > pSize {
		return false
	}
	var em [2]byte
	if n, err := readAtExact(pr, em[:], pos); err != nil || n < 2 {
		return false
	}
	if binary.LittleEndian.Uint16(em[:]) != 0x1C94 {
		return false
	}
	if exactSize && pos+35 > pSize {
		return false
	}
	return true
}

var yacCRC16Tab = func() [256]uint16 {
	var tab [256]uint16
	for i := 0; i < 256; i++ {
		c := uint16(i) << 8
		for b := 0; b < 8; b++ {
			if (c & 0x8000) != 0 {
				c = (c << 1) ^ 0x1021
			} else {
				c <<= 1
			}
		}
		tab[i] = c
	}
	return tab
}()

func yacCRC16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc = ((crc << 8) | uint16(b)) ^ yacCRC16Tab[crc>>8]
	}
	return crc
}

func isValidYAC(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 0x36 {
		return false
	}
	var lead [20]byte
	if n, err := readAtExact(pr, lead[:], 0); err != nil || n < 20 {
		return false
	}
	if lead[14] != 'Y' || lead[15] != 'C' {
		return false
	}
	wantCRC := binary.LittleEndian.Uint16(lead[0:2])
	hdrSize := int(binary.LittleEndian.Uint16(lead[2:4]))
	blockSize := int64(binary.LittleEndian.Uint32(lead[4:8]))
	blockType := binary.LittleEndian.Uint16(lead[8:10])
	verNeeded := binary.LittleEndian.Uint16(lead[10:12])

	if hdrSize < 0x36 || hdrSize > 0x0FFF || int64(hdrSize) > blockSize || blockType != 1 || verNeeded > 0x0100 {
		return false
	}
	if int64(hdrSize) > pSize || (exactSize && blockSize > pSize) {
		return false
	}
	hdr := make([]byte, hdrSize)
	if n, err := readAtExact(pr, hdr, 0); err != nil || n < hdrSize {
		return false
	}
	return yacCRC16(hdr[2:]) == wantCRC
}

func isValidArhangel(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 25 {
		return false
	}
	var hdr [21]byte
	if n, err := readAtExact(pr, hdr[:], 0); err != nil || n < 21 {
		return false
	}
	if hdr[0] != 'L' || hdr[1] != 'G' {
		return false
	}
	count := binary.LittleEndian.Uint16(hdr[2:4])
	if count == 0 {
		return false
	}
	method := hdr[4] & 0x0F
	if method > 4 {
		return false
	}
	compSize := int64(binary.LittleEndian.Uint32(hdr[5:9]))
	origSize := int64(binary.LittleEndian.Uint32(hdr[9:13]))
	if compSize > origSize {
		return false
	}
	if exactSize && 25+compSize > pSize {
		return false
	}

	// Validate path + non-empty printable filename starting at offset 21.
	scanLen := int64(256)
	if pSize-21 < scanLen {
		scanLen = pSize - 21
	}
	buf := make([]byte, scanLen)
	n, err := readAtExact(pr, buf, 21)
	if err != nil || n < 4 {
		return false
	}
	buf = buf[:n]
	pathEnd := bytes.IndexByte(buf, 0)
	if pathEnd < 0 {
		return false
	}
	for i := 0; i < pathEnd; i++ {
		if buf[i] < 0x20 || buf[i] == 0x7F {
			return false
		}
	}
	rest := buf[pathEnd+1:]
	nameEnd := bytes.IndexByte(rest, 0)
	if nameEnd <= 0 {
		return false
	}
	for i := 0; i < nameEnd; i++ {
		if rest[i] < 0x20 || rest[i] == 0x7F {
			return false
		}
	}
	return true
}

func isValidMSXiE(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 25 {
		return false
	}
	var hdr [25]byte
	if n, err := readAtExact(pr, hdr[:], 0); err != nil || n < 25 {
		return false
	}
	if hdr[0] != 'M' || hdr[1] != 'S' {
		return false
	}
	ver := hdr[2]
	meth := hdr[3]
	if ver == 0 || ver > 0x20 || (meth != 1 && meth != 2) {
		return false
	}
	origSize := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	compSize := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	nameLen := int(hdr[12])
	if nameLen == 0 || nameLen > 12 {
		return false
	}
	for i := 0; i < nameLen; i++ {
		c := hdr[13+i]
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	if meth == 2 && compSize != origSize {
		return false
	}
	if meth == 1 && compSize < 4 {
		return false
	}
	if exactSize && 25+compSize > pSize {
		return false
	}
	return true
}

func isValidNaShrink(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 18 {
		return false
	}
	var hdr [17]byte
	if n, err := readAtExact(pr, hdr[:], 0); err != nil || n < 17 {
		return false
	}
	if hdr[0] != 'N' || hdr[1] != 'S' || hdr[2] != 'K' {
		return false
	}
	cSize := int64(binary.LittleEndian.Uint32(hdr[3:7]))
	fnSize := int(hdr[16])
	if fnSize == 0 || 17+int64(fnSize) > pSize {
		return false
	}
	if exactSize && 17+int64(fnSize)+cSize > pSize {
		return false
	}
	fn := make([]byte, fnSize)
	if n, err := readAtExact(pr, fn, 17); err != nil || n < fnSize {
		return false
	}
	for _, b := range fn {
		if b < 0x20 || b == 0x7F {
			return false
		}
	}
	return true
}

func isValidX1(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 18 {
		return false
	}
	var raw [50]byte
	readLen := len(raw)
	if pSize < int64(readLen) {
		readLen = int(pSize)
	}
	n, err := readAtExact(pr, raw[:readLen], 0)
	if err != nil || n < 18 || raw[0] != 'X' || raw[1] != '1' {
		return false
	}
	buf := raw[2:n]
	flags := buf[0]
	// First member cannot be a solid continuation (0x40).
	if (flags & 0x40) != 0 {
		return false
	}
	is16BitSize := (flags & 0x10) != 0
	is8BitName := (flags & 0x20) != 0
	hasDate := (flags & 0x04) != 0
	hasOSAttr := (flags & 0x08) != 0

	// flags(1) + checksum(1) + dosTime(2) + origCRC(4) + compCRC(4) = 12 bytes
	pos := 12
	if is16BitSize {
		pos += 4 // origSize16 + compSize16
	} else {
		pos += 8 // origSize32 + compSize32
	}
	if pos >= len(buf) {
		return false
	}
	var nameLen int
	if is8BitName {
		nameLen = int(buf[pos])
		pos++
	} else {
		if pos+2 > len(buf) {
			return false
		}
		nameLen = int(binary.LittleEndian.Uint16(buf[pos : pos+2]))
		pos += 2
	}
	if nameLen == 0 || nameLen > 512 || pos >= len(buf) {
		return false
	}
	method := buf[pos]
	pos++
	if method > 1 {
		return false
	}
	if hasDate {
		pos += 2
	}
	if hasOSAttr {
		pos += 3
	}
	if pos > len(buf) || 2+int64(pos)+int64(nameLen) > pSize {
		return false
	}
	var sum byte
	for i := 0; i < pos; i++ {
		sum += buf[i]
	}
	if sum != 0 {
		return false
	}
	_ = exactSize
	return true
}

func isValidQuantum(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 16 {
		return false
	}
	var hdr [8]byte
	if n, err := readAtExact(pr, hdr[:], 0); err != nil || n < 8 {
		return false
	}
	if hdr[0] != 'D' || hdr[1] != 'S' {
		return false
	}
	majorVer := hdr[2]
	numFiles := int(binary.LittleEndian.Uint16(hdr[4:6]))
	windowBits := hdr[6]
	if majorVer > 2 || numFiles == 0 || windowBits < 10 || windowBits > 21 {
		return false
	}
	if exactSize && int64(numFiles)*11 > pSize-8 {
		return false
	}
	return true
}

func isValidDZip(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 12 {
		return false
	}
	var hdr [12]byte
	if n, err := readAtExact(pr, hdr[:], 0); err != nil || n < 12 {
		return false
	}
	if hdr[0] != 'D' || hdr[1] != 'Z' {
		return false
	}
	major, minor := hdr[2], hdr[3]
	if major < 1 || major > 3 || minor > 9 {
		return false
	}
	dirOff := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	numFiles := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	if dirOff < 12 || numFiles <= 0 || numFiles > 100000 {
		return false
	}
	recSize := int64(32)
	if major == 1 {
		recSize = 24
	}
	if exactSize && (dirOff >= pSize || dirOff+numFiles*recSize > pSize) {
		return false
	}
	return true
}
