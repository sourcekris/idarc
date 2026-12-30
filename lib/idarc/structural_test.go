package idarc

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func buildTestZAR() []byte {
	// Payload (5B) + tag(0x80+5) + "A.TXT" + cSize(5, 4B LE) + 4B unk + "PT&"
	var buf bytes.Buffer
	buf.WriteString("hello")
	buf.WriteByte(0x80 + 5)
	buf.WriteString("A.TXT")
	_ = binary.Write(&buf, binary.LittleEndian, int32(-5)) // negated size variant
	buf.Write([]byte{0, 0, 0, 0})
	buf.WriteString("PT&")
	return buf.Bytes()
}

func buildTestRKive(locked bool) []byte {
	payload := make([]byte, 32)
	payload[8] = 0x05 // valid mode byte at dirOff=8
	var tr [20]byte
	binary.LittleEndian.PutUint32(tr[0:4], 0)      // dataStart
	binary.LittleEndian.PutUint32(tr[4:8], 8)      // dirOff
	binary.LittleEndian.PutUint16(tr[8:10], 0)     // dirVol
	binary.LittleEndian.PutUint32(tr[10:14], 1)    // numFiles
	binary.LittleEndian.PutUint16(tr[14:16], 0)    // numVols
	binary.LittleEndian.PutUint16(tr[16:18], 0x1192)
	tr[18], tr[19] = 'R', 'K'

	var in [36]byte
	copy(in[16:], tr[:])
	sum := sha1.Sum(in[:])
	var le [20]byte
	for i := 0; i < 5; i++ {
		le[i*4+0] = sum[i*4+3]
		le[i*4+1] = sum[i*4+2]
		le[i*4+2] = sum[i*4+1]
		le[i*4+3] = sum[i*4+0]
	}
	hash := append([]byte(nil), le[1:17]...)
	if locked {
		hash[0] ^= 0xFF
	}
	out := append(payload, hash...)
	return append(out, tr[:]...)
}

func buildTestARG() []byte {
	var hdr [26]byte
	hdr[0] = 0x00
	copy(hdr[1:14], "HELLO.TXT\x00")
	binary.LittleEndian.PutUint16(hdr[14:16], 0x63C0) // 12:30:00
	binary.LittleEndian.PutUint16(hdr[16:18], 0x1EAF) // 1995-05-15
	binary.LittleEndian.PutUint32(hdr[18:22], 4)      // origSize
	binary.LittleEndian.PutUint32(hdr[22:26], 4)      // compSize
	out := append(hdr[:], []byte("data")...)
	return append(out, 0x01)
}

func buildTestCPZ(badCRC bool) []byte {
	table := make([]byte, 32)
	copy(table[4:19], "TEST.TXT\x00")
	table[19] = 0 // Store
	binary.LittleEndian.PutUint32(table[20:24], 4)
	binary.LittleEndian.PutUint32(table[24:28], 4)

	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 1)
	crc := crc32.ChecksumIEEE(table)
	if badCRC {
		crc ^= 1
	}
	binary.LittleEndian.PutUint32(hdr[4:8], crc)
	out := append(hdr[:], table...)
	return append(out, []byte("abcd")...)
}

func buildTestBSA() []byte {
	name := "README.TXT"
	hlen := 22 + len(name)
	hdr := make([]byte, hlen)
	hdr[0] = 0xAE
	hdr[1] = 7 // LZ77
	binary.LittleEndian.PutUint32(hdr[2:6], 4)
	binary.LittleEndian.PutUint32(hdr[6:10], 4)
	hdr[20] = byte(len(name))
	copy(hdr[21:21+len(name)], name)
	hdr[21+len(name)] = 0

	out := []byte{byte(hlen), 0x00}
	out = append(out, hdr...)
	out = append(out, []byte("data")...)
	return append(out, 0x00, 0x00)
}

func buildTestARX() []byte {
	name := "DEMO.TXT"
	hdrSize := 22 + len(name)
	hdr := make([]byte, hdrSize)
	copy(hdr[0:5], "-lh1-")
	hdr[5] = 0x00
	binary.LittleEndian.PutUint32(hdr[6:10], 0) // stored
	binary.LittleEndian.PutUint32(hdr[10:14], 4)
	hdr[19] = 0x00
	hdr[20] = byte(len(name))
	copy(hdr[21:21+len(name)], name)
	var sum byte
	for _, b := range hdr {
		sum += b
	}
	out := []byte{byte(hdrSize), sum}
	out = append(out, hdr...)
	out = append(out, []byte("test")...)
	return append(out, 0x00)
}

func buildTestDietData144() []byte {
	out := make([]byte, 6+11+4)
	copy(out[0:6], []byte{0xb4, 0x4c, 0xcd, 0x21, 0x9d, 0x89})
	copy(out[6:9], "dlz")
	binary.LittleEndian.PutUint16(out[10:12], 4) // cmprLen = 4
	return out
}

func buildTestDietData102() []byte {
	out := make([]byte, 2+11+4)
	copy(out[0:5], []byte{0x9d, 0x89, 'd', 'l', 'z'})
	binary.LittleEndian.PutUint16(out[6:8], 4)
	return out
}

func buildTestDietDisguisedCOM(badCRC bool) []byte {
	payload := []byte("compressed-payload-bytes")
	out := make([]byte, 35+11+len(payload))
	out[0] = 0xbe
	copy(out[17:25], dietSigOld)
	out[32] = 0xe9
	// No literal "dlz" at 35..37 (disguised).
	binary.LittleEndian.PutUint16(out[35+4:35+6], uint16(len(payload)))
	crc := crc16ARC(payload)
	if badCRC {
		crc ^= 0x1234
	}
	binary.LittleEndian.PutUint16(out[35+6:35+8], crc)
	copy(out[35+11:], payload)
	return out
}

func buildTestDietEXE() []byte {
	// Minimal DOS MZ EXE with entry point at offset 64 containing sigEXELdr + sigEXEMov + "dlz".
	buf := buildTestDOSMZ(1, 0, nil) // 512 bytes, hdrPar = 4 => 64 bytes
	binary.LittleEndian.PutUint16(buf[20:22], 0) // ip = 0
	binary.LittleEndian.PutUint16(buf[22:24], 0) // cs = 0 => ep = 64
	copy(buf[64:72], dietSigEXELdr)
	copy(buf[64+20:64+43], dietSigEXEMov)
	copy(buf[64+55:64+58], "dlz")
	return buf
}

func TestBackportedStructuralParsers(t *testing.T) {
	dwcPadded := append(buildValidDWC(), make([]byte, 128)...)
	dwcSFX := buildTestDOSMZ(1, 0, dwcPadded)

	pftV2 := []byte{0x00, 'P', 0x00, 0x14, 0x12, 0x34, 0x12, 0x34, 0x01, 0x00}
	pftV3 := []byte{0x00, 'P', 0x00, 0x1E, 0xAB, 0xCD, 0xAB, 0xCD, 0x01, 0x00}
	pftBadID := []byte{0x00, 'P', 0x00, 0x14, 0x12, 0x34, 0x99, 0x99, 0x01, 0x00}

	cases := []struct {
		name string
		path string
		data []byte
		want ArchiveType
	}{
		{"zar_valid_noext", "mystery.bin", buildTestZAR(), ZAR},
		{"zar_bad_footer_only", "fake.bin", append([]byte("random junk"), []byte("PT&")...), Invalid},
		{"rkive_sha1_valid", "mystery.bin", buildTestRKive(false), RKive},
		{"rkive_locked_valid", "mystery.bin", buildTestRKive(true), RKive},
		{"arg_valid_noext", "mystery.bin", buildTestARG(), ARG},
		{"cpz_crc32_noext", "mystery.bin", buildTestCPZ(false), CPZ},
		{"cpz_bad_crc_rejected", "fake.cpz", buildTestCPZ(true), Invalid},
		{"bsa_v16_noext", "mystery.bin", buildTestBSA(), BSN},
		{"arx_structural_noext", "mystery.bin", buildTestARX(), ARX},
		{"dwc_nul_padded", "mystery.bin", dwcPadded, DWC},
		{"dwc_sfx_exe", "setup.exe", dwcSFX, DWC},
		{"pft_v2", "mystery.bin", pftV2, PFT},
		{"pft_v3", "mystery.bin", pftV3, PFT},
		{"pft_bad_id_rejected", "fake.bin", pftBadID, Invalid},
		{"diet_data_v144", "mystery.bin", buildTestDietData144(), Diet},
		{"diet_data_v102", "mystery.bin", buildTestDietData102(), Diet},
		{"diet_disguised_com_valid", "prog.com", buildTestDietDisguisedCOM(false), Diet},
		{"diet_disguised_com_bad_crc", "prog.com", buildTestDietDisguisedCOM(true), Invalid},
		{"diet_mz_entrypoint_exe", "packed.exe", buildTestDietEXE(), Diet},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := IdentifyReader(bytes.NewReader(tc.data), int64(len(tc.data)), tc.path)
			if res.Type != tc.want {
				t.Fatalf("IdentifyReader(%s) = %d (%s), want %d (%s)",
					tc.name, res.Type, res.Type.String(), tc.want, tc.want.String())
			}
		})
	}
}
