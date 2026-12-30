package idarc

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"hash/crc32"
	"io"
)

const (
	maxStructuralEntries = 4096
	maxCPZHeaderTable    = 2 * 1024 * 1024
)

// isValidPFT validates ImagiSOFT PACKER (PFT) v2 (00 50 00 14) and v3
// (00 50 00 1E) headers, including the duplicated 16-bit archive ID and
// non-zero volume number.
func isValidPFT(id []byte) bool {
	if len(id) < 9 {
		return false
	}
	v2 := id[0] == 0x00 && id[1] == 'P' && id[2] == 0x00 && id[3] == 0x14
	v3 := id[0] == 0x00 && id[1] == 'P' && id[2] == 0x00 && id[3] == 0x1E
	if !v2 && !v3 {
		return false
	}
	return id[4] == id[6] && id[5] == id[7] && id[8] != 0
}

// isValidARX validates the ARX LHA-variant member chain without relying on
// the .arx file extension.
func isValidARX(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 25 {
		return false
	}
	var off int64
	var count int
	var lead [2]byte
	for off < pSize && count < maxStructuralEntries {
		n, err := readAtExact(pr, lead[:1], off)
		if err != nil || n < 1 {
			break
		}
		hdrSize := int64(lead[0])
		if hdrSize == 0 {
			break
		}
		if hdrSize < 23 || off+2+hdrSize > pSize {
			return false
		}
		if n, err = readAtExact(pr, lead[:], off); err != nil || n < 2 {
			return false
		}
		hdr := make([]byte, hdrSize)
		if n, err = readAtExact(pr, hdr, off+2); err != nil || int64(n) < hdrSize {
			return false
		}
		if lead[1] != 0x00 {
			var sum byte
			for _, b := range hdr {
				sum += b
			}
			if sum != lead[1] {
				return false
			}
		}
		if string(hdr[0:5]) != "-lh1-" || hdr[5] != 0x00 || hdr[19] != 0x00 {
			return false
		}
		fnLen := int(hdr[20])
		if fnLen == 0 || int64(22+fnLen) != hdrSize {
			return false
		}
		fnBytes := bytes.TrimRight(hdr[21:21+fnLen], "\x00")
		if len(fnBytes) == 0 {
			return false
		}
		for _, b := range fnBytes {
			if b < 0x20 || b > 0x7E {
				return false
			}
		}
		cmpr := int64(binary.LittleEndian.Uint32(hdr[6:10]))
		orig := int64(binary.LittleEndian.Uint32(hdr[10:14]))
		packed := cmpr
		if packed == 0 {
			packed = orig
		}
		dataOff := off + 2 + hdrSize
		if exactSize && dataOff+packed > pSize {
			return false
		}
		count++
		if !exactSize {
			return true
		}
		off = dataOff + packed
	}
	return count > 0
}

// isValidBSA validates PhysTechSoft BSA v1.6/v1.9 archives (0x00 0xAE header
// chain) without false-positiving on arbitrary binary streams.
func isValidBSA(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 25 {
		return false
	}
	var pos int64
	var count int
	var lead [2]byte
	for pos < pSize && count < maxStructuralEntries {
		if pos+1 == pSize {
			n, err := readAtExact(pr, lead[:1], pos)
			if err == nil && n == 1 && lead[0] == 0 {
				break
			}
			return false
		}
		n, err := readAtExact(pr, lead[:], pos)
		if err != nil || n < 2 {
			return false
		}
		if lead[0] == 0 && lead[1] == 0 {
			break
		}
		if lead[1] != 0x00 {
			return false
		}
		hlen := int64(lead[0])
		if hlen < 23 || pos+2+hlen > pSize {
			return false
		}
		hdr := make([]byte, hlen)
		if n, err = readAtExact(pr, hdr, pos+2); err != nil || int64(n) < hlen {
			return false
		}
		if hdr[0] != 0xAE {
			return false
		}
		switch hdr[1] {
		case 0, 2, 3, 5, 6, 7:
		default:
			return false
		}
		nameLen := int(hdr[20])
		if nameLen == 0 || int64(22+nameLen) != hlen || hdr[21+nameLen] != 0 {
			return false
		}
		for _, c := range hdr[21 : 21+nameLen] {
			if c < 0x20 || c > 0x7E {
				return false
			}
		}
		packedSize := int64(binary.LittleEndian.Uint32(hdr[2:6]))
		dataOff := pos + 2 + hlen
		if exactSize && dataOff+packedSize > pSize {
			return false
		}
		count++
		if !exactSize {
			return true
		}
		pos = dataOff + packedSize
	}
	return count > 0
}

// isValidCPZ validates CP Shrink (.cpz) archives via their exact IEEE CRC-32
// over the member header table, requiring no file extension.
func isValidCPZ(pr io.ReaderAt, pSize int64, exactSize bool) bool {
	if pr == nil || pSize < 8+32 {
		return false
	}
	var hdr [8]byte
	if n, err := readAtExact(pr, hdr[:], 0); err != nil || n < 8 {
		return false
	}
	numMembers := binary.LittleEndian.Uint32(hdr[0:4])
	if numMembers < 1 || numMembers > 0xFFFF {
		return false
	}
	hdrsLen := int64(numMembers) * 32
	if hdrsLen > maxCPZHeaderTable || 8+hdrsLen > pSize {
		return false
	}
	hdrTable := make([]byte, hdrsLen)
	if n, err := readAtExact(pr, hdrTable, 8); err != nil || int64(n) < hdrsLen {
		return false
	}
	wantCRC := binary.LittleEndian.Uint32(hdr[4:8])
	if crc32.ChecksumIEEE(hdrTable) != wantCRC {
		return false
	}
	dataPos := 8 + hdrsLen
	for i := uint32(0); i < numMembers; i++ {
		rec := hdrTable[int(i)*32 : int(i+1)*32]
		nameRaw := rec[4:19]
		if idx := bytes.IndexByte(nameRaw, 0); idx >= 0 {
			nameRaw = nameRaw[:idx]
		}
		if len(nameRaw) == 0 || rec[19] > 2 {
			return false
		}
		cmprLen := int64(binary.LittleEndian.Uint32(rec[24:28]))
		if exactSize && dataPos+cmprLen > pSize {
			return false
		}
		dataPos += cmprLen
	}
	return true
}

// isValidDWC validates Dean W. Cooper's DWC archive trailer and directory,
// stripping up to 4096 trailing NUL padding bytes commonly appended to DWC SFXes.
func isValidDWC(r io.ReaderAt, size int64) bool {
	const trailerMin = 27
	if r == nil || size < trailerMin {
		return false
	}
	effSize := size
	var tr [trailerMin]byte
	if n, err := readAtExact(r, tr[:], effSize-trailerMin); err != nil || n < trailerMin {
		return false
	}
	if !bytes.Equal(tr[24:27], []byte("DWC")) {
		scanLen := int64(4096)
		if scanLen > size {
			scanLen = size
		}
		tail := make([]byte, int(scanLen))
		if n, err := readAtExact(r, tail, size-scanLen); err != nil || int64(n) < scanLen {
			return false
		}
		trimmed := len(tail)
		for trimmed > 0 && tail[trimmed-1] == 0 {
			trimmed--
		}
		effSize = size - int64(len(tail)-trimmed)
		if effSize < trailerMin {
			return false
		}
		if n, err := readAtExact(r, tr[:], effSize-trailerMin); err != nil || n < trailerMin {
			return false
		}
		if !bytes.Equal(tr[24:27], []byte("DWC")) {
			return false
		}
	}

	trailerLen := int64(binary.LittleEndian.Uint16(tr[0:2]))
	if trailerLen < trailerMin || trailerLen > effSize {
		return false
	}
	fhSize := int64(tr[2])
	if fhSize < 30 || fhSize > 128 {
		return false
	}
	nMembers := int64(binary.LittleEndian.Uint16(tr[20:22]))
	if nMembers == 0 {
		return trailerLen == 27 && fhSize == 34
	}
	dirPos := (effSize - trailerLen) - fhSize*nMembers
	if dirPos < 0 {
		return false
	}

	// Validate up to the first 64 directory entries to eliminate random "DWC" collisions.
	checkCount := nMembers
	if checkCount > 64 {
		checkCount = 64
	}
	dirRaw := make([]byte, fhSize*checkCount)
	if n, err := readAtExact(r, dirRaw, dirPos); err != nil || int64(n) < int64(len(dirRaw)) {
		return false
	}
	for i := int64(0); i < checkCount; i++ {
		rec := dirRaw[i*fhSize : (i+1)*fhSize]
		nameRaw := rec[0:12]
		if idx := bytes.IndexByte(nameRaw, 0); idx >= 0 {
			nameRaw = nameRaw[:idx]
		}
		if len(nameRaw) == 0 {
			return false
		}
		for _, c := range nameRaw {
			if c < 0x20 || c > 0x7E {
				return false
			}
		}
		cmprLen := int64(binary.LittleEndian.Uint32(rec[21:25]))
		cmprPos := int64(binary.LittleEndian.Uint32(rec[25:29]))
		if cmprPos+cmprLen > effSize {
			return false
		}
	}
	return true
}

// isValidZAR validates Zip-Archiv (.zar) archives by verifying the "PT&" footer
// and walking the backwards directory until exact file size accounting matches.
func isValidZAR(r io.ReaderAt, size int64) bool {
	const footerLen = 7
	const maxNameLen = 12
	if r == nil || size < footerLen+6 {
		return false
	}
	var magic [3]byte
	if n, err := readAtExact(r, magic[:], size-3); err != nil || n < 3 || !bytes.Equal(magic[:], []byte("PT&")) {
		return false
	}

	cursor := size - footerLen
	accounted := int64(footerLen)
	var dataTotal int64
	var entries int
	var sizeBuf [4]byte
	var tagBuf [1]byte
	var fnBuf [maxNameLen]byte

	for accounted < size && entries < maxStructuralEntries {
		if cursor < 4 {
			return false
		}
		if n, err := readAtExact(r, sizeBuf[:], cursor-4); err != nil || n < 4 {
			return false
		}
		rawSize := int32(binary.LittleEndian.Uint32(sizeBuf[:]))
		cSize := int64(rawSize)
		if cSize < 0 {
			cSize = -cSize
		}
		cursor -= 4
		accounted += 4

		found := false
		var fnLen int
		var fnStart int64
		for cand := 1; cand <= maxNameLen; cand++ {
			tagPos := cursor - 1 - int64(cand)
			if tagPos < 0 {
				break
			}
			if n, err := readAtExact(r, tagBuf[:], tagPos); err != nil || n < 1 {
				return false
			}
			if int(tagBuf[0])-0x80 == cand {
				fnLen = cand
				fnStart = tagPos + 1
				cursor = tagPos
				found = true
				break
			}
		}
		if !found {
			return false
		}
		if n, err := readAtExact(r, fnBuf[:fnLen], fnStart); err != nil || n < fnLen {
			return false
		}
		for _, b := range fnBuf[:fnLen] {
			if b < 0x20 || b > 0x7E {
				return false
			}
		}
		dataTotal += cSize
		accounted += int64(fnLen) + 1 + cSize
		if accounted > size {
			return false
		}
		entries++
	}
	return accounted == size && entries > 0 && dataTotal <= cursor
}

// isValidRKive validates Malcolm Taylor's RKIVE v1.92b1 (.rkv) 36-byte EOF
// footer, verifying its SHA-1 LE trailer hash (or locked-archive header).
func isValidRKive(r io.ReaderAt, size int64) bool {
	const (
		rkvHashSize   = 16
		rkvFooterSize = 36
		rkvVer192b1   = 0x1192
	)
	if r == nil || size < rkvFooterSize+3 {
		return false
	}
	var footer [rkvFooterSize]byte
	if n, err := readAtExact(r, footer[:], size-rkvFooterSize); err != nil || n < rkvFooterSize {
		return false
	}
	storedHash := footer[:rkvHashSize]
	trRaw := footer[rkvHashSize:]
	if trRaw[18] != 'R' || trRaw[19] != 'K' {
		return false
	}
	verWord := binary.LittleEndian.Uint16(trRaw[16:18])
	if verWord != rkvVer192b1 {
		return false
	}
	dataStart := binary.LittleEndian.Uint32(trRaw[0:4])
	dirOff := binary.LittleEndian.Uint32(trRaw[4:8])
	dirVol := binary.LittleEndian.Uint16(trRaw[8:10])
	numFiles := binary.LittleEndian.Uint32(trRaw[10:14])
	numVols := binary.LittleEndian.Uint16(trRaw[14:16])

	if int64(dataStart) >= size-rkvFooterSize || int64(dirOff) >= size-rkvFooterSize {
		return false
	}
	if numFiles == 0 || numFiles > 1_000_000 {
		return false
	}

	var in [36]byte
	copy(in[16:], trRaw)
	sum := sha1.Sum(in[:])
	var le [20]byte
	for i := 0; i < 5; i++ {
		le[i*4+0] = sum[i*4+3]
		le[i*4+1] = sum[i*4+2]
		le[i*4+2] = sum[i*4+1]
		le[i*4+3] = sum[i*4+0]
	}
	if bytes.Equal(storedHash, le[1:17]) {
		return true
	}

	// Password-locked/encrypted RKIVE archive check.
	var hdr [3]byte
	if n, err := readAtExact(r, hdr[:], int64(dirOff)); err != nil || n < 3 {
		return false
	}
	return dataStart == 0 && dirVol == 0 && numVols == 0 && dirOff >= 3 && (hdr[0]&0x0F) <= 10
}

// isValidARG validates Igor Pavlov's 1994 DOS ARG v1.00.001 entry chain ending
// with an exact 0x01 terminator byte at size-1.
func isValidARG(r io.ReaderAt, size int64) bool {
	const argEntryHdrSz = 26
	if r == nil || size < argEntryHdrSz+1 {
		return false
	}
	var pos int64
	var entries int
	var tag [1]byte
	var hdr [argEntryHdrSz]byte

	for pos < size && entries < maxStructuralEntries {
		if n, err := readAtExact(r, tag[:], pos); err != nil || n < 1 {
			return false
		}
		if tag[0] == 0x01 {
			return pos == size-1 && entries > 0
		}
		if tag[0] != 0x00 || pos+argEntryHdrSz >= size {
			return false
		}
		if n, err := readAtExact(r, hdr[:], pos); err != nil || n < argEntryHdrSz {
			return false
		}
		if !validStrictDOS83Name(hdr[1:14]) {
			return false
		}
		dosTime := binary.LittleEndian.Uint16(hdr[14:16])
		dosDate := binary.LittleEndian.Uint16(hdr[16:18])
		if !validNonZeroDOSTimestamp(dosDate, dosTime) {
			return false
		}
		compSize := int64(binary.LittleEndian.Uint32(hdr[22:26]))
		dataOff := pos + argEntryHdrSz
		if compSize < 0 || dataOff+compSize >= size {
			return false
		}
		pos = dataOff + compSize
		entries++
	}
	return false
}

func validStrictDOS83Name(raw []byte) bool {
	nul := bytes.IndexByte(raw, 0)
	if nul <= 0 || nul > 12 {
		return false
	}
	name := raw[:nul]
	dotPos := -1
	for i, c := range name {
		if c < 0x21 || c > 0x7E {
			return false
		}
		switch c {
		case '\\', '/', ':', '*', '?', '"', '<', '>', '|':
			return false
		case '.':
			if dotPos >= 0 {
				return false
			}
			dotPos = i
		}
	}
	if dotPos == 0 {
		return false
	}
	if dotPos < 0 {
		return len(name) <= 8
	}
	return dotPos <= 8 && len(name)-dotPos-1 <= 3
}

func validNonZeroDOSTimestamp(dosDate, dosTime uint16) bool {
	if dosDate == 0 {
		return false
	}
	month := (dosDate >> 5) & 0x0F
	day := dosDate & 0x1F
	hour := (dosTime >> 11) & 0x1F
	minute := (dosTime >> 5) & 0x3F
	sec2 := dosTime & 0x1F
	return month >= 1 && month <= 12 && day >= 1 && day <= 31 && hour <= 23 && minute <= 59 && sec2 <= 29
}

// --- DIET (Teddy Matsumoto) Full Structural Detector ---

var (
	dietSig9d89   = []byte{0x9d, 0x89}
	dietSigDLZ    = []byte("dlz")
	dietSigInt21  = []byte{0xb4, 0x4c, 0xcd, 0x21}
	dietSigOld    = []byte{0xfd, 0xf3, 0xa5, 0xfc, 0x8b, 0xf7, 0xbf, 0x00}
	dietSigEXELdr = []byte{0xfc, 0x06, 0x1e, 0x0e, 0x8c, 0xc8, 0x01, 0x06}
	dietSigEXEMov = []byte{
		0x8e, 0xdb, 0x8e, 0xc0, 0x33, 0xf6, 0x33, 0xff,
		0xb9, 0x08, 0x00, 0xf3, 0xa5, 0x4b, 0x48, 0x4a,
		0x79, 0xee, 0x8e, 0xc3, 0x8e, 0xd8, 0xbe,
	}
)

var crc16ARCTab = func() [256]uint16 {
	var tab [256]uint16
	for i := 0; i < 256; i++ {
		c := uint16(i)
		for b := 0; b < 8; b++ {
			if (c & 1) != 0 {
				c = (c >> 1) ^ 0xA001
			} else {
				c >>= 1
			}
		}
		tab[i] = c
	}
	return tab
}()

func crc16ARC(data []byte) uint16 {
	var c uint16
	for _, b := range data {
		c = (c >> 8) ^ crc16ARCTab[(c^uint16(b))&0xFF]
	}
	return c
}

// isValidDietStream validates DIET compressed data files (v1.00, v1.02–1.20,
// v1.44–1.45) and COM files (including disguised COM files verified via CRC-16/ARC).
func isValidDietStream(r io.ReaderAt, size int64, exactSize bool) bool {
	if r == nil || size < 10 {
		return false
	}
	peekLen := int64(80)
	if size < peekLen {
		peekLen = size
	}
	buf := make([]byte, int(peekLen))
	n, err := readAtExact(r, buf, 0)
	if err != nil || n < 10 {
		return false
	}
	buf = buf[:n]

	var (
		dlzPosKnown  bool
		dlzPos       int64
		verifyCRCNow bool
		cmprPos      int64
	)

	switch {
	case buf[0] == 0xb4 && len(buf) >= 9 && bytes.Equal(buf[0:4], dietSigInt21) && bytes.Equal(buf[4:6], dietSig9d89):
		if bytes.Equal(buf[6:9], dietSigDLZ) {
			dlzPosKnown = true
			dlzPos = 6
		} else {
			cmprPos = 8
		}
	case buf[0] == 0x9d && len(buf) >= 5 && bytes.Equal(buf[0:2], dietSig9d89) && bytes.Equal(buf[2:5], dietSigDLZ):
		dlzPosKnown = true
		dlzPos = 2
	case buf[0] == 0xbe && len(buf) >= 46 && bytes.Equal(buf[17:25], dietSigOld) && bytes.Equal(buf[35:38], dietSigDLZ):
		dlzPosKnown = true
		dlzPos = 35
	case buf[0] == 0xbe && len(buf) >= 46 && bytes.Equal(buf[17:25], dietSigOld) && buf[32] == 0xe9:
		dlzPosKnown = true
		dlzPos = 35
		verifyCRCNow = true
	case buf[0] == 0xbf && len(buf) >= 37 && bytes.Equal(buf[17:25], dietSigOld):
		cmprPos = 37
	case buf[0] == 0xf9 && len(buf) >= 68 && bytes.Equal(buf[10:12], dietSig9d89) && bytes.Equal(buf[65:68], dietSigDLZ):
		dlzPosKnown = true
		dlzPos = 65
	default:
		return false
	}

	if dlzPosKnown {
		if dlzPos+11 > size {
			return false
		}
		var dlz [11]byte
		if dn, derr := readAtExact(r, dlz[:], dlzPos); derr != nil || dn < 11 {
			return false
		}
		// Bit 7 of dlz[3] indicates multi-block DIET; still valid DIET header when "dlz" tag is present,
		// except for disguised COM files where we require a single-block CRC-16/ARC match.
		cmprLen := (int64(dlz[3]&0x0f) << 16) | int64(binary.LittleEndian.Uint16(dlz[4:6]))
		crcReported := binary.LittleEndian.Uint16(dlz[6:8])
		cmprPos = dlzPos + 11
		if cmprPos > size {
			return false
		}
		if exactSize && (dlz[3]&0x80) == 0 && cmprPos+cmprLen > size {
			return false
		}
		if verifyCRCNow {
			if !exactSize || (dlz[3]&0x80) != 0 || cmprLen <= 0 || cmprLen > 1<<20 || cmprPos+cmprLen > size {
				return false
			}
			comp := make([]byte, cmprLen)
			if cn, cerr := readAtExact(r, comp, cmprPos); cerr != nil || int64(cn) < cmprLen {
				return false
			}
			if crc16ARC(comp) != crcReported {
				return false
			}
		}
		return true
	}

	return cmprPos <= size
}

// isValidDietEXE validates DIET-packed MZ executables via their MZ entry point
// stub signature (v1.00–v1.45), in addition to legacy fixed-offset signatures.
func isValidDietEXE(r io.ReaderAt, size int64) bool {
	if r == nil || size < 128 {
		return false
	}
	var mz [28]byte
	if n, err := readAtExact(r, mz[:], 0); err != nil || n < 28 || !hasMZMagic(mz[:2]) {
		return false
	}
	hdrPar := int64(binary.LittleEndian.Uint16(mz[8:10]))
	ip := int64(binary.LittleEndian.Uint16(mz[20:22]))
	cs := int64(int16(binary.LittleEndian.Uint16(mz[22:24])))
	ep := hdrPar*16 + cs*16 + ip
	if ep >= 28 && ep+55 <= size {
		stubLen := int64(66)
		if ep+stubLen > size {
			stubLen = size - ep
		}
		stub := make([]byte, int(stubLen))
		if n, err := readAtExact(r, stub, ep); err == nil && n >= 55 {
			if bytes.Equal(stub[0:8], dietSigEXELdr) && bytes.Equal(stub[20:43], dietSigEXEMov) {
				return true
			}
		}
	}
	return isDietPacked(r, size)
}
