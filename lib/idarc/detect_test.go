package idarc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

func buildValidARJ(flags byte, leadPad int, extraName string) []byte {
	hdr := make([]byte, 34+len(extraName))
	hdr[0] = 30 // first_hdr_size
	hdr[4] = flags
	hdr[6] = 2 // main archive header type
	copy(hdr[30:], extraName)

	var buf bytes.Buffer
	for i := 0; i < leadPad; i++ {
		buf.WriteByte(0)
	}
	buf.Write([]byte{0x60, 0xea})
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(hdr)))
	buf.Write(hdr)
	_ = binary.Write(&buf, binary.LittleEndian, crc32.ChecksumIEEE(hdr))
	return buf.Bytes()
}

func buildValidTAR(ustar bool) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{
		Name: "hello.txt",
		Mode: 0o644,
		Size: 5,
	}
	if ustar {
		hdr.Format = tar.FormatUSTAR
	} else {
		hdr.Format = tar.FormatGNU
	}
	_ = tw.WriteHeader(hdr)
	_, _ = tw.Write([]byte("hello"))
	_ = tw.Close()
	data := buf.Bytes()
	if !ustar {
		// Strip "ustar" magic to produce a pure V7 TAR header with valid checksum.
		copy(data[257:265], make([]byte, 8))
		var sum int64
		for i := 0; i < 512; i++ {
			b := data[i]
			if i >= 148 && i < 156 {
				b = ' '
			}
			sum += int64(b)
		}
		copy(data[148:156], fmt.Sprintf("%06o\x00 ", sum))
	}
	return data
}

func buildGZIP(payload []byte, fname string) []byte {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	gw.Name = fname
	_, _ = gw.Write(payload)
	_ = gw.Close()
	return buf.Bytes()
}

func buildValidLBR() []byte {
	buf := make([]byte, 256)
	buf[0] = 0x00
	copy(buf[1:12], "           ")
	binary.LittleEndian.PutUint16(buf[12:14], 0)
	binary.LittleEndian.PutUint16(buf[14:16], 1) // 1 directory sector
	// Slot 1: active member
	buf[32] = 0x00
	copy(buf[33:44], "README  TXT")
	binary.LittleEndian.PutUint16(buf[44:46], 1)
	binary.LittleEndian.PutUint16(buf[46:48], 1)
	// Slots 2 & 3: unused
	buf[64] = 0xFF
	buf[96] = 0xFF
	return buf
}

func buildValidDWC() []byte {
	// 1 directory entry (34B) + 27B trailer = 61 bytes.
	buf := make([]byte, 34+27)
	copy(buf[0:9], "TEST.TXT\x00")
	tr := buf[34:]
	binary.LittleEndian.PutUint16(tr[0:2], 27)
	binary.LittleEndian.PutUint16(tr[2:4], 34)
	binary.LittleEndian.PutUint32(tr[20:24], 1)
	copy(tr[24:27], "DWC")
	return buf
}

func buildValidARC(method byte, name string, payload []byte, pakNameSig bool, eofFE bool) []byte {
	hdrLen := 29
	if method == 1 {
		hdrLen = 25
	}
	hdr := make([]byte, hdrLen)
	hdr[0] = 0x1A
	hdr[1] = method
	copy(hdr[2:14], name)
	if pakNameSig {
		hdr[12], hdr[13], hdr[14] = 0x14, 0x15, 0x13
	}
	binary.LittleEndian.PutUint32(hdr[15:19], uint32(len(payload)))
	// DOS date: 1995-05-15 => ((15)<<9)|(5<<5)|15 = 0x1EAF; time: 12:30:00 => 0x63C0
	binary.LittleEndian.PutUint16(hdr[19:21], 0x1EAF)
	binary.LittleEndian.PutUint16(hdr[21:23], 0x63C0)
	if method >= 2 {
		binary.LittleEndian.PutUint32(hdr[25:29], uint32(len(payload)))
	}
	out := append(hdr, payload...)
	if eofFE {
		out = append(out, 0x1A, 0xFE, 0x00)
	} else {
		out = append(out, 0x1A, 0x00)
	}
	return out
}

func buildValidHYP(method string, name string, payload []byte) []byte {
	hdr := make([]byte, 22)
	hdr[0] = 0x1A
	copy(hdr[1:3], method)
	hdr[3] = 0x25
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(payload)))
	hdr[21] = byte(len(name))
	out := append(hdr, []byte(name)...)
	return append(out, payload...)
}

func buildValidHA(name string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("HA")
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	buf.WriteByte(0x20) // version 2, method 0 (CPY)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // CRC
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // timestamp
	buf.WriteByte(0)                                       // empty path
	buf.WriteString(name)
	buf.WriteByte(0)
	buf.WriteByte(0) // machine info len 0
	buf.Write(payload)
	return buf.Bytes()
}

func buildValidAIN() []byte {
	hdr := make([]byte, 32)
	hdr[0] = 0x21
	hdr[1] = 0x12 // access 1, method 2
	hdr[2] = 0x00
	hdr[3] = 0x00
	binary.LittleEndian.PutUint16(hdr[8:10], 1)
	binary.LittleEndian.PutUint32(hdr[14:18], 24)
	var sum uint16
	for _, b := range hdr[:22] {
		sum += uint16(b)
	}
	binary.LittleEndian.PutUint16(hdr[22:24], sum^0x5555)
	return hdr
}

func buildValidSKY() []byte {
	buf := make([]byte, 12+35)
	binary.LittleEndian.PutUint16(buf[0:2], 0x40BC)
	buf[2] = 0x15
	binary.LittleEndian.PutUint16(buf[4:6], 1)
	binary.LittleEndian.PutUint16(buf[12:14], 0x1C94)
	return buf
}

func buildValidYAC() []byte {
	hdr := make([]byte, 0x36)
	binary.LittleEndian.PutUint16(hdr[2:4], 0x36)
	binary.LittleEndian.PutUint32(hdr[4:8], 0x36)
	binary.LittleEndian.PutUint16(hdr[8:10], 1)
	binary.LittleEndian.PutUint16(hdr[10:12], 0x0100)
	hdr[14], hdr[15] = 'Y', 'C'
	binary.LittleEndian.PutUint16(hdr[0:2], yacCRC16(hdr[2:]))
	return hdr
}

func buildValidArhangel() []byte {
	var buf bytes.Buffer
	buf.WriteString("LG")
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	buf.WriteByte(0x00) // pred=0, method=0 (CPY)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(4))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(4))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	buf.WriteByte(0)
	buf.WriteString("file.txt\x00")
	buf.Write([]byte{0, 0})
	buf.WriteString("data")
	return buf.Bytes()
}

func buildValidMSXiE() []byte {
	hdr := make([]byte, 25+4)
	hdr[0], hdr[1] = 'M', 'S'
	hdr[2] = 0x0E
	hdr[3] = 2 // Store
	binary.LittleEndian.PutUint32(hdr[4:8], 4)
	binary.LittleEndian.PutUint32(hdr[8:12], 4)
	hdr[12] = 5
	copy(hdr[13:18], "A.TXT")
	copy(hdr[25:], "test")
	return hdr
}

func buildValidX1() []byte {
	// "X1" + flags(0x30: 16-bit size, 8-bit name) + checksum + dosTime(2) + origCRC(4) + compCRC(4) + orig16(2) + comp16(2) + nameLen(1) + method(1)
	body := make([]byte, 18)
	body[0] = 0x30 // 16-bit size, 8-bit name
	body[16] = 5   // nameLen = 5
	body[17] = 0   // method = Store
	var sum byte
	for i := 0; i < len(body); i++ {
		if i != 1 {
			sum += body[i]
		}
	}
	body[1] = -sum
	out := append([]byte("X1"), body...)
	return append(out, []byte("A.TXT")...)
}

func buildValidLHA(tag string) []byte {
	hdr := make([]byte, 28)
	hdr[0] = 26
	copy(hdr[2:7], tag)
	hdr[20] = 0 // level 0
	hdr[21] = 5
	copy(hdr[22:27], "A.TXT")
	return hdr
}

func TestAllLegacyFixesAndPortedFormats(t *testing.T) {
	// Crush helpers
	crushZIP := make([]byte, 64)
	copy(crushZIP[0:4], "PK\x03\x04")
	copy(crushZIP[30:40], "TEST.CRU\x00")

	crushARJ := buildValidARJ(0, 0, "DATA.CRU\x00")
	// Ensure .CRU sits in [23..38]; buildValidARJ puts name at byte 4+30=34.

	crushLZH := make([]byte, 64)
	copy(crushLZH[0:7], "\x20\x00-lh5-")
	copy(crushLZH[24:32], "FILE.CRU")

	crushZOO := make([]byte, 64)
	copy(crushZOO[0:4], "ZOO ")
	copy(crushZOO[20:24], []byte{0xdc, 0xa7, 0xc4, 0xfd})
	copy(crushZOO[34:40], "CRUSH$")

	crushHA := buildValidHA("DATA.CRU", []byte("abcd"))

	// ZIP variants
	zipDeflateWithBZhName := make([]byte, 48)
	copy(zipDeflateWithBZhName[0:4], "PK\x03\x04")
	binary.LittleEndian.PutUint16(zipDeflateWithBZhName[8:10], 8) // Deflate
	copy(zipDeflateWithBZhName[30:], "BZh_tricky.txt")

	zipBZip2 := make([]byte, 48)
	copy(zipBZip2[0:4], "PK\x03\x04")
	binary.LittleEndian.PutUint16(zipBZip2[8:10], 12) // BZip2 method

	zipEmpty := make([]byte, 22)
	copy(zipEmpty[0:4], "PK\x05\x06")

	// RAR v4 & v5 flags
	rar4MVAV := append([]byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x00, 0, 0, 0x73, 0x21, 0x00}, make([]byte, 16)...)
	rar5MVLock := []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00, 0, 0, 0, 0, 4, 1, 0, 0x05}
	aceMVAV := []byte{0, 0, 0x31, 0, 0, 0, 0x18, '*', '*', 'A', 'C', 'E', '*', '*', 0, 0}

	// NaShrink
	nsk := make([]byte, 17+5+4)
	copy(nsk[0:3], "NSK")
	binary.LittleEndian.PutUint32(nsk[3:7], 4)
	nsk[16] = 5
	copy(nsk[17:22], "a.txt")

	// Quantum
	quant := make([]byte, 32)
	copy(quant[0:2], "DS")
	quant[2] = 0
	quant[3] = 2
	binary.LittleEndian.PutUint16(quant[4:6], 1)
	quant[6] = 14

	// DZip
	dzip := make([]byte, 12+32)
	copy(dzip[0:2], "DZ")
	dzip[2] = 2
	dzip[3] = 6
	binary.LittleEndian.PutUint32(dzip[4:8], 12)
	binary.LittleEndian.PutUint32(dzip[8:12], 1)

	cases := []struct {
		name   string
		path   string
		data   []byte
		want   ArchiveType
		wantMV bool
		wantAV bool
	}{
		// Crush* (previously dead code)
		{"crush_uncomp", "a.cru", append([]byte("CRUSH v1.8\x0a\x1a\x00"), make([]byte, 20)...), CrushUncomp, false, false},
		{"crush_zip", "a.zip", crushZIP, CrushZIP, false, false},
		{"crush_arj", "a.arj", crushARJ, CrushARJ, false, false},
		{"crush_lzh", "a.lzh", crushLZH, CrushLZH, false, false},
		{"crush_zoo", "a.zoo", crushZOO, CrushZOO, false, false},
		{"crush_ha", "a.ha", crushHA, CrushHA, false, false},

		// ZIP & PKZip6/BZip2
		{"zip_deflate_bzh_name", "a.zip", zipDeflateWithBZhName, ZIP, false, false},
		{"zip_pkzip6_bzip2", "a.zip", zipBZip2, PKZip6BZip2, false, false},
		{"zip_pk00pk", "a.zip", append([]byte("PK00PK\x03\x04"), make([]byte, 32)...), ZIP, false, false},
		{"zip_empty_eocd", "empty.zip", zipEmpty, ZIP, false, false},

		// GZIP / TGZ / Unix compress 4.3
		{"gzip_with_fname", "a.gz", buildGZIP([]byte("plain text content"), "hello.txt"), GZIP, false, false},
		{"gzip_without_fname", "a.gz", buildGZIP([]byte("plain text content"), ""), GZIP, false, false},
		{"tgz_with_fname", "a.tar.gz", buildGZIP(buildValidTAR(true), "archive.tar"), TGZ, false, false},
		{"tgz_without_fname", "a.tgz", buildGZIP(buildValidTAR(false), ""), TGZ, false, false},
		{"unix_compress_16", "a.Z", []byte{0x1f, 0x9d, 0x90, 0x41, 0x42}, GZIP, false, false},
		{"unix_compress_12", "a.Z", []byte{0x1f, 0x9d, 0x8c, 0x41, 0x42}, GZIP, false, false},

		// ARJ / SARJ / RAR / ACE + MV/AV flags
		{"arj_valid", "a.arj", buildValidARJ(0, 0, "a.arj\x00"), ARJ, false, false},
		{"arj_offset2_mv_av", "a.arj", buildValidARJ(0x44, 2, "a.arj\x00"), ARJ, true, true},
		{"sarj_ext", "a.srj", buildValidARJ(0, 0, "a.srj\x00"), SARJ, false, false},
		{"rar4_mv_av", "a.rar", rar4MVAV, RAR, true, true},
		{"rar5_mv_lock", "a.rar", rar5MVLock, RAR, true, true},
		{"rar14", "a.rar", append([]byte("RE~\x5e"), make([]byte, 12)...), RAR, false, false},
		{"ace_mv_av", "a.ace", aceMVAV, ACE, true, true},

		// BZip2 / BZip
		{"bzip2_valid", "a.bz2", append([]byte("BZh91AY&SY"), make([]byte, 16)...), BZip2, false, false},
		{"bzip2_empty", "empty.bz2", []byte{'B', 'Z', 'h', '9', 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0, 0, 0, 0}, BZip2, false, false},
		{"bzip2_level0_invalid", "bad.bz2", append([]byte("BZh01AY&SY"), make([]byte, 16)...), Invalid, false, false},
		{"bzip1_valid", "a.bz", []byte{'B', 'Z', '0', '1', 0x7f, 0xff, 0x41, 0x58, 0xdb, 0x51, 0x70, 0x02, 0xa0, 0x04}, BZip, false, false},
		{"bzip1_ascii_rejected", "notes.txt", []byte("BZ01 is a model number in plain text.\n"), Invalid, false, false},

		// LHA family
		{"lzh_lh5", "a.lzh", buildValidLHA("-lh5-"), LZH, false, false},
		{"lhark_lh7", "a.lzh", buildValidLHA("-lh7-"), LHark, false, false},
		{"lzs_lz5", "a.lzs", buildValidLHA("-lz5-"), LZS, false, false},
		{"put_lZ0", "a.put", buildValidLHA("-lZ0-"), PUT, false, false},
		{"mar_ah5", "a.mar", buildValidLHA("-ah5-"), MAR, false, false},
		{"car_lzh", "a.car", buildValidLHA("-lh5-"), CAR, false, false},
		{"car_compact_hdr", "HELLO.CAR", []byte("\x22\x35-lh0-\x0e\x00\x00\x00\x0e\x00\x00\x00\x09HELLO.TXT\xba\x32\x20\x00"), CAR, false, false},
		{"arx_lh0", "a.arx", buildValidLHA("-lh0-"), ARX, false, false},
		{"swag_sw1", "a.swg", buildValidLHA("-sw1-"), Swag, false, false},
		{"sar_lh5", "a.sar", buildValidLHA(" LH5 "), SAR, false, false},
		{"sar_lh0", "a.sar", buildValidLHA(" LH0 "), SAR, false, false},

		// Corrected signatures
		{"hap_fixed", "a.hap", append([]byte("\x91\x33HF"), make([]byte, 16)...), HAP, false, false},
		{"hap_old_typo_rejected", "a.bin", append([]byte("\x13HF"), make([]byte, 16)...), Invalid, false, false},
		{"jarcs_fixed", "a.j", append([]byte("JARCS"), make([]byte, 16)...), JArcs, false, false},
		{"jar_arjsoftware", "a.j", append(make([]byte, 14), []byte("\x1aJar\x1b\x00test")...), JAR, false, false},
		{"crosse_pac_fixed", "a.pac", append([]byte("DSIGDCC"), make([]byte, 16)...), CrossePAC, false, false},
		{"nulib_fixed", "a.shk", append([]byte("N\xf5F\xe9l\xe5"), make([]byte, 16)...), NuLIB, false, false},
		{"kboom_fixed", "a.kbo", append([]byte("\xa8MP\xa8"), make([]byte, 16)...), KBoom, false, false},
		{"zet_fixed", "a.zet", append([]byte("OZ\xdd"), make([]byte, 16)...), ZET, false, false},
		{"zet_old_typo_rejected", "a.bin", append([]byte("OZ\xbe"), make([]byte, 16)...), Invalid, false, false},
		{"packmagic_fixed", "a.pck", append([]byte("\x40\xe2\x01\x00"), make([]byte, 16)...), PackMagic, false, false},
		{"lzo_fixed", "a.lzo", append([]byte("\x89LZO\x00\x0d\x0a\x1a\x0a"), make([]byte, 16)...), LZO, false, false},
		{"lzo_old_typo_rejected", "a.bin", append([]byte("\x8dLZO"), make([]byte, 16)...), Invalid, false, false},
		{"mscompress_szdd", "a.ex_", append([]byte("SZDD\x88\xf0\x27\x33"), make([]byte, 16)...), MSCompress, false, false},
		{"mscompress_kwaj", "a.ex_", append([]byte("KWAJ\x88\xf0\x27\xd1"), make([]byte, 16)...), MSCompress, false, false},
		{"esp_hardened", "a.esp", append([]byte("ESP>"), make([]byte, 16)...), ESP, false, false},
		{"uc2_hardened", "a.uc2", append([]byte("UC2\x1a"), make([]byte, 16)...), UC2, false, false},
		{"asd01", "a.asd", append([]byte("ASD01"), make([]byte, 16)...), ASD, false, false},

		// Structural TAR, LBR, DWC
		{"tar_ustar_noext", "mystery.bin", buildValidTAR(true), TAR, false, false},
		{"tar_v7_noext", "mystery.bin", buildValidTAR(false), TAR, false, false},
		{"lbr_ludef5_noext", "mystery.bin", buildValidLBR(), LBR, false, false},
		{"dwc_trailer", "mystery.bin", buildValidDWC(), DWC, false, false},

		// ARC / PAK / ARC+ / HYP
		{"arc_valid", "a.arc", buildValidARC(8, "HELLO.TXT", []byte("compressed"), false, false), ARC, false, false},
		{"pak_method10", "a.pak", buildValidARC(10, "HELLO.TXT", []byte("crushed"), false, false), PAK, false, false},
		{"pak_name_sig", "a.pak", buildValidARC(8, "A.TXT", []byte("data"), true, false), PAK, false, false},
		{"pak_eof_fe", "a.pak", buildValidARC(8, "A.TXT", []byte("data"), false, true), PAK, false, false},
		{"arcplus_method20", "a.arc", buildValidARC(0x14, "INFO.DAT", []byte("info"), false, false), ARCPlus, false, false},
		{"hyp_hp", "a.hyp", buildValidHYP("HP", "FILE.TXT", []byte("payload")), HYP, false, false},
		{"hyp_st", "a.hyp", buildValidHYP("ST", "FILE.TXT", []byte("payload")), HYP, false, false},

		// Hardened Tier 2 retro formats
		{"ha_valid", "a.ha", buildValidHA("hello.txt", []byte("hello")), HA, false, false},
		{"ha_empty", "empty.ha", []byte{'H', 'A', 0, 0}, HA, false, false},
		{"codec_before_nsq", "a.cdc", []byte{0x76, 0xFF, 0x25, 0x00, 'T', 'E', 'S', 'T', '.', 'T', 'X', 'T', 0}, Codec, false, false},
		{"nsq_squeeze", "a.tqt", []byte{0x76, 0xFF, 0x01, 0x02, 'T', 'E', 'S', 'T', '.', 'T', 'X', 'T', 0}, NSQ, false, false},
		{"ain_checksum", "a.ain", buildValidAIN(), AIN, false, false},
		{"sky_valid", "a.sky", buildValidSKY(), SKY, false, false},
		{"yac_crc16", "a.yc", buildValidYAC(), YAC, false, false},
		{"arhangel_valid", "a.lg", buildValidArhangel(), Arhangel, false, false},
		{"msxie_valid", "a.xie", buildValidMSXiE(), MSXiE, false, false},
		{"nashrink_valid", "a.nsk", nsk, NaShrink, false, false},
		{"x1_checksum", "a.x", buildValidX1(), X1, false, false},
		{"quantum_valid", "a.q", quant, Quantum, false, false},
		{"dzip_valid", "a.dz", dzip, DZip, false, false},
		{"uharc_v6", "a.uha", append([]byte{'U', 'H', 'A', 6}, make([]byte, 40)...), UHarc, false, false},
		{"xpack_data_with_jm", "a.xpa", []byte("xpa1234567890jm"), XPackData, false, false},
		{"xpack_disk_with_jm", "a.xdi", []byte("jm1234567890jm"), XPackDiskimage, false, false},
		{"xpack_single_with_jm", "a.xpd", []byte("\xcd jm1234567890jm"), XPackSingleData, false, false},
		{"acb_with_ext", "a.acb", []byte{0x01, 0x82, 0x05, 0x00, 0x11, 0x22}, ACB, false, false},
		{"carcomp_with_ext", "a.car", []byte{0x01, 0x02, 0x03, 0x04}, CARComp, false, false},

		// Ported Pascal formats
		{"gif89a", "a.gif", append([]byte("GIF89a"), make([]byte, 16)...), GIF, false, false},
		{"jfif", "a.jpg", append([]byte{0xff, 0xd8, 0xff, 0xe0, 0, 16, 'J', 'F', 'I', 'F'}, make([]byte, 16)...), JFIF, false, false},
		{"dms", "a.dms", append([]byte("DMS!"), make([]byte, 16)...), DMS, false, false},
		{"sapcar", "a.sar", append([]byte("CAR 2.00RG"), make([]byte, 16)...), SAPCAR, false, false},
		{"ppmd", "a.pmd", append([]byte{0x8f, 0xaf, 0xac, 0x84}, make([]byte, 16)...), PPMD, false, false},
		{"propack_rnc1", "a.rnc", append([]byte("RNC\x01"), make([]byte, 16)...), ProPack, false, false},
		{"qfc", "a.qfc", append([]byte("\x1aQF\x1a"), make([]byte, 16)...), QFC, false, false},
		{"szip", "a.sz", append([]byte("SZ\x0a\x04"), make([]byte, 16)...), Szip, false, false},
		{"blakhole", "a.bh", append([]byte("BH\x05\x07"), make([]byte, 16)...), BlakHole, false, false},
		{"tpac", "a.tpc", append([]byte("\x04TPAC\x03"), make([]byte, 16)...), TPac, false, false},
		{"winimage", "a.ima", append([]byte{0xeb, 0x3c, 0x90}, append([]byte("WINIMAGE"), make([]byte, 16)...)...), WinImage, false, false},
		{"dc", "a.dc", append([]byte("<DC-098b>"), make([]byte, 16)...), DC, false, false},
		{"installit", "a.ii", append(make([]byte, 16), []byte("xxx32")...), InstallIt, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := IdentifyReader(bytes.NewReader(tc.data), int64(len(tc.data)), tc.path)
			if res.Type != tc.want || res.MultipleVolume != tc.wantMV || res.AV != tc.wantAV {
				t.Fatalf("IdentifyReader = (%v mv=%v av=%v), want (%v mv=%v av=%v)",
					res.Type, res.MultipleVolume, res.AV, tc.want, tc.wantMV, tc.wantAV)
			}
		})
	}
}

func TestTier3NonOverlayEXEsAndPackers(t *testing.T) {
	makeMZAt := func(size int, off int, sig []byte) []byte {
		pages := uint16((size + 511) / 512)
		lastPage := uint16(size % 512)
		buf := buildTestDOSMZ(pages, lastPage, nil)
		copy(buf[off:], sig)
		return buf
	}

	cases := []struct {
		name string
		data []byte
		want ArchiveType
	}{
		{"ainexe_non_overlay", makeMZAt(512, 32, []byte("AIN")), AINEXE},
		{"ucexe_non_overlay", makeMZAt(512, 28, []byte("UC2X")), UCEXE},
		{"apackage_non_overlay", makeMZAt(512, 48, []byte("aPKG")), APackage},
		{"wwpack_non_overlay", makeMZAt(512, 28, []byte("WWP")), WWPack},
		{"lzexe_non_overlay", makeMZAt(512, 28, []byte("LZ")), LZExe},
		{"pklite_off30", makeMZAt(512, 30, []byte("PK")), PKLite},
		{"pklite_off46", makeMZAt(512, 46, []byte("PK")), PKLite},
		{"tinyprog", makeMZAt(512, 28, []byte("tz")), TinyProg},
		{"arj_win_sfx_lowercase", makeMZAt(1024, 900, []byte("arjsfx")), ARJ},
		{"arj_dos_sfx_off85", makeMZAt(512, 85, []byte("ARJSFX")), ARJ},
		{"installshield_sfx", makeMZAt(1024, 0x3AF, []byte("InstallShield Self")), InstallShield},
		{"compack_sfx", makeMZAt(512, 100, []byte("Collis\x00\x00SFX")), CompackSfx},
		{"lharc_sfx", makeMZAt(512, 38, []byte("LHarc's SFX")), LZH},
		{"lzs_sfx", makeMZAt(512, 32, []byte("SFX by LARC")), LZS},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".exe")
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			// Verify all 3 entry points return identical results on non-overlay EXEs.
			r1 := IdentifyReader(bytes.NewReader(tc.data), int64(len(tc.data)), p)
			r2, err := IdentifyFile(p)
			if err != nil {
				t.Fatalf("IdentifyFile error: %v", err)
			}
			d, err := NewDetector(p)
			if err != nil {
				t.Fatalf("NewDetector error: %v", err)
			}
			r3 := d.Detect()
			if r1.Type != tc.want || r2.Type != tc.want || r3.Type != tc.want {
				t.Fatalf("parity mismatch: reader=%v file=%v legacy=%v, want %v", r1.Type, r2.Type, r3.Type, tc.want)
			}
		})
	}

	// Verify PE .rsrc CAB (no overlay!) works via IdentifyFile AND NewDetector, not just Reader.
	t.Run("pe_rsrc_cab_file_parity", func(t *testing.T) {
		cab := make([]byte, 64)
		copy(cab[:8], "MSCF\x00\x00\x00\x00")
		binary.LittleEndian.PutUint32(cab[8:12], 64)
		binary.LittleEndian.PutUint32(cab[16:20], 44)
		cab[24], cab[25] = 3, 1
		binary.LittleEndian.PutUint16(cab[26:28], 1)
		binary.LittleEndian.PutUint16(cab[28:30], 1)
		pe := buildTestPE(".rsrc", cab)

		p := filepath.Join(dir, "iexpress.exe")
		if err := os.WriteFile(p, pe, 0o600); err != nil {
			t.Fatal(err)
		}
		if res, err := IdentifyFile(p); err != nil || res.Type != CAB {
			t.Fatalf("IdentifyFile(pe_rsrc_cab) = (%v, %v), want CAB", res.Type, err)
		}
		d, err := NewDetector(p)
		if err != nil {
			t.Fatal(err)
		}
		if res := d.Detect(); res.Type != CAB {
			t.Fatalf("NewDetector(pe_rsrc_cab).Detect() = %v, want CAB", res.Type)
		}
	})
}

func TestLargeFileWindowCacheAndLazyOpenParity(t *testing.T) {
	dir := t.TempDir()

	// 1. ISO 9660 > 64 KiB (magic at 0x8000, exercises lazyFileReader in NewDetector).
	iso := make([]byte, 80*1024)
	iso[0x8000] = 1
	copy(iso[0x8001:0x8006], "CD001")
	iso[0x8006] = 1

	// 2. DMG > 64 KiB (EOF trailer served from windowCache without reopening).
	dmg := make([]byte, 70*1024)
	copy(dmg[len(dmg)-512:], "koly")
	binary.BigEndian.PutUint32(dmg[len(dmg)-508:len(dmg)-504], 4)
	binary.BigEndian.PutUint32(dmg[len(dmg)-504:len(dmg)-500], 512)

	// 3. PE ZIP SFX > 64 KiB (overlay served from windowCache).
	peBig := append(buildTestPE(".rdata", make([]byte, 68*1024)), []byte("PK\x03\x04bigoverlay")...)

	for _, tc := range []struct {
		name string
		data []byte
		want ArchiveType
	}{
		{"large_iso", iso, ISO9660},
		{"large_dmg", dmg, DMG},
		{"large_pe_zip_sfx", peBig, ZIP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".bin")
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			r1, err := IdentifyFile(p)
			if err != nil || r1.Type != tc.want {
				t.Fatalf("IdentifyFile = (%v, %v), want %v", r1.Type, err, tc.want)
			}
			d, err := NewDetector(p)
			if err != nil {
				t.Fatal(err)
			}
			if r2 := d.Detect(); r2.Type != tc.want {
				t.Fatalf("NewDetector.Detect = %v, want %v", r2.Type, tc.want)
			}
			if r3 := IdentifyReader(bytes.NewReader(tc.data), int64(len(tc.data)), p); r3.Type != tc.want {
				t.Fatalf("IdentifyReader = %v, want %v", r3.Type, tc.want)
			}
		})
	}
}

func TestManualDetectorStructCompatibility(t *testing.T) {
	// Mirrors goExtract/internal/identify/idarc_bridge.go passing a pre-sliced
	// 255-byte post-overlay buffer with non-zero Offset and base-only Path.
	buf := append([]byte("BIX0\x00\x00\x00\x00"), make([]byte, 247)...)
	det := &Detector{
		Path:   "nonexistent_relative.exe",
		IDStr:  buf,
		Size:   int64(len(buf)),
		Offset: 512,
		Reader: bytes.NewReader(buf),
	}
	if res := det.Detect(); res.Type != BIX {
		t.Fatalf("manual Detector BIX = %v, want BIX", res.Type)
	}

	// DOS MZ with 0x1A padding overlay passed as post-overlay slice must be Invalid.
	pad := bytes.Repeat([]byte{0x1A}, 112)
	detPad := &Detector{
		Path:   "tool.exe",
		IDStr:  pad,
		Size:   int64(len(pad)),
		Offset: 512,
		Reader: bytes.NewReader(pad),
	}
	if res := detPad.Detect(); res.Type != Invalid {
		t.Fatalf("manual Detector 0x1A padding = %v, want Invalid", res.Type)
	}
}

func TestDiskImagesNotHijackedByWeakHeuristics(t *testing.T) {
	// ISO9660 with malicious leading bytes that previously matched ARC/ARJ/HA/LG/ACB + ".tar" in filename.
	prefixes := [][]byte{
		{0x1A, 0x08, 'A', '.', 'T', 'X', 'T', 0},
		{0x60, 0xea, 0x00, 0x00},
		[]byte("HAPPY BOOT SECTOR"),
		[]byte("LG BOOT SECTOR"),
		{0x01, 0x82, 0x03, 0x00},
	}
	for i, pref := range prefixes {
		iso := make([]byte, 0x9000)
		copy(iso[0:], pref)
		iso[0x8000] = 1
		copy(iso[0x8001:0x8006], "CD001")
		iso[0x8006] = 1
		res := IdentifyReader(bytes.NewReader(iso), int64(len(iso)), fmt.Sprintf("disk_%d.tar.iso", i))
		if res.Type != ISO9660 {
			t.Fatalf("prefix %d hijacked ISO9660 as %v", i, res.Type)
		}
	}
}

func TestFalsePositivesAndRandomFuzz(t *testing.T) {
	// 1. Plaintext & filename traps that previously caused false positives.
	traps := []struct {
		name string
		path string
		data []byte
	}{
		{"plain_ha", "note.txt", []byte("HAPPY BIRTHDAY TO YOU! HAVE A GREAT DAY!")},
		{"plain_lg", "note.txt", []byte("LG Electronics press release 2026")},
		{"plain_ms_crlf", "note.txt", []byte("MS\n\tindented line of text\n")},
		{"plain_x11", "note.txt", []byte("X11 window system configuration file")},
		{"plain_esp32", "note.txt", []byte("ESP32 firmware release notes")},
		{"plain_board", "note.txt", []byte("BOARD MEETING MINUTES 2026")},
		{"plain_uhaul", "note.txt", []byte("UHAUL rental confirmation #12345")},
		{"plain_psa", "note.txt", []byte("PSA: Please update your passwords")},
		{"plain_asdf", "note.txt", []byte("ASDFGHJKL keyboard test")},
		{"plain_777", "note.txt", []byte("777-300ER aircraft specifications")},
		{"plain_xpack", "note.txt", []byte("xpack documentation without trailer")},
		{"plain_rar_text", "note.txt", []byte("Rar! I am a dinosaur")},
		{"plain_crush_text", "note.txt", []byte("CRUSHING IT today!")},
		{"fake_tar_filename", "readme.tar.txt", []byte("This is just a README mentioning tar.")},
		{"fake_lbr_filename", "notes.lbr", []byte("Plain text file with .lbr extension")},
		{"fake_car_substring", "notes.car.txt", []byte("Plain text file mentioning .car")},
		{"fake_acb_no_ext", "random.bin", []byte{0x01, 0x82, 0x05, 0x00, 0x11, 0x22, 0x33, 0x44}},
		{"raw_arj_bad_crc", "fake.bin", append([]byte{0x60, 0xea, 0x22, 0x00}, make([]byte, 48)...)},
		{"all_zero_512", "zeros.tar", make([]byte, 1024)},
		{"cpm_eof_padding", "pad.bin", bytes.Repeat([]byte{0x1A}, 128)},
		{"empty_file", "empty.bin", []byte{}},
	}

	for _, tc := range traps {
		t.Run(tc.name, func(t *testing.T) {
			res := IdentifyReader(bytes.NewReader(tc.data), int64(len(tc.data)), tc.path)
			if res.Type != Invalid {
				t.Fatalf("trap %q falsely matched %d (%s), want Invalid", tc.name, res.Type, res.Type.String())
			}
			// Also verify DetectSystem does not false-positive on bad ARJ etc.
			if typ, src, ok := DetectSystem(bytes.NewReader(tc.data), int64(len(tc.data))); ok {
				t.Fatalf("DetectSystem trap %q falsely matched %v via %s", tc.name, typ, src)
			}
		})
	}

	// 2. Truncation safety (0..64 bytes across random/crafted inputs) — must never panic.
	rng := rand.New(rand.NewSource(1337))
	for sz := 0; sz <= 64; sz++ {
		buf := make([]byte, sz)
		_, _ = rng.Read(buf)
		_ = IdentifyReader(bytes.NewReader(buf), int64(sz), "trunc.bin")
	}

	// 3. 20,000 deterministic pseudo-random buffers => 0 false positives.
	const trials = 20000
	var fp int
	for i := 0; i < trials; i++ {
		sz := 1 + rng.Intn(4096)
		buf := make([]byte, sz)
		_, _ = rng.Read(buf)
		res := IdentifyReader(bytes.NewReader(buf), int64(sz), "random.bin")
		if res.Type != Invalid {
			fp++
			if fp <= 10 {
				t.Errorf("random trial %d (len=%d, head=%x) falsely matched %d (%s)",
					i, sz, buf[:minInt(len(buf), 16)], res.Type, res.Type.String())
			}
		}
	}
	if fp > 0 {
		t.Fatalf("got %d false positives across %d random buffers", fp, trials)
	}
}

func TestArchiveTypeStringAndAliases(t *testing.T) {
	if ZIP.String() != "ZIP" {
		t.Fatalf("ZIP.String() = %q, want ZIP", ZIP.String())
	}
	if Invalid.String() != "unknown" {
		t.Fatalf("Invalid.String() = %q, want unknown", Invalid.String())
	}
	if ArchiveType(0).String() != "unknown" {
		t.Fatalf("ArchiveType(0).String() = %q, want unknown", ArchiveType(0).String())
	}
	if Archive777 != _777 || OPaque != oPAQue || APackage != aPackage || SevenZip != _7z {
		t.Fatalf("exported ArchiveType aliases mismatch")
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
