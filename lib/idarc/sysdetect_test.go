package idarc

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func buildTestPE(secName string, secData []byte) []byte {
	const peOff = 0x80
	const rawPtr = 0x200
	rawSize := ((len(secData) + 511) / 512) * 512
	if rawSize == 0 {
		rawSize = 512
	}
	pe := make([]byte, rawPtr+rawSize)
	pe[0], pe[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(pe[60:64], peOff)
	copy(pe[peOff:peOff+4], "PE\x00\x00")
	binary.LittleEndian.PutUint16(pe[peOff+6:peOff+8], 1)
	secOff := peOff + 24
	copy(pe[secOff:secOff+8], secName)
	binary.LittleEndian.PutUint32(pe[secOff+16:secOff+20], uint32(rawSize))
	binary.LittleEndian.PutUint32(pe[secOff+20:secOff+24], rawPtr)
	copy(pe[rawPtr:], secData)
	return pe
}

func TestDetectSystemAndSFX(t *testing.T) {
	assertDet := func(name string, data []byte, want ArchiveType) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			d := NewDetectorFromReader(bytes.NewReader(data), int64(len(data)), "mystery.bin")
			res := d.Detect()
			if res.Type != want {
				t.Fatalf("Detect() = %d (%s), want %d (%s)", res.Type, PackerNames[res.Type], want, PackerNames[want])
			}
		})
	}

	assertDet("zstd", append([]byte{0x28, 0xb5, 0x2f, 0xfd}, make([]byte, 32)...), Zstd)
	assertDet("lz4_std", append([]byte{0x04, 0x22, 0x4d, 0x18}, make([]byte, 32)...), LZ4)
	assertDet("lz4_legacy", append([]byte{0x02, 0x21, 0x4c, 0x18}, make([]byte, 32)...), LZ4)
	assertDet("mozlz4", append([]byte("mozLz40\x00"), make([]byte, 32)...), MozLZ4)
	assertDet("snappy", append([]byte{0xff, 0x06, 0x00, 0x00, 's', 'N', 'a', 'P', 'p', 'Y'}, make([]byte, 32)...), Snappy)
	assertDet("chm", append([]byte("ITSF\x03\x00\x00\x00"), make([]byte, 32)...), CHM)
	assertDet("iscab", append([]byte("ISc(\x01\x52\x00\x01"), make([]byte, 32)...), InstallShieldCAB)
	assertDet("rpm", append([]byte{0xed, 0xab, 0xee, 0xdb}, make([]byte, 32)...), RPM)
	assertDet("zpaq_v1", append([]byte("zPQ\x01\x01\xc4"), make([]byte, 32)...), ZPAQ)
	assertDet("par2", append([]byte("PAR2\x00PKT"), make([]byte, 32)...), PAR2)
	assertDet("vhdx", append([]byte("vhdxfile"), make([]byte, 32)...), VHDX)
	assertDet("wim", append([]byte("MSWIM\x00\x00\x00"), make([]byte, 32)...), WIM)

	sqfs := make([]byte, 64)
	copy(sqfs[:4], "hsqs")
	binary.LittleEndian.PutUint16(sqfs[28:30], 4)
	assertDet("squashfs", sqfs, SquashFS)

	cram := make([]byte, 64)
	binary.LittleEndian.PutUint32(cram[:4], 0x28cd3d45)
	copy(cram[16:32], "Compressed ROMFS")
	assertDet("cramfs", cram, CramFS)

	romfs := make([]byte, 64)
	copy(romfs[:8], "-rom1fs-")
	binary.BigEndian.PutUint32(romfs[8:12], 64)
	assertDet("romfs", romfs, ROMFS)

	vmdk := make([]byte, 64)
	copy(vmdk[:4], "KDMV")
	binary.LittleEndian.PutUint32(vmdk[4:8], 1)
	assertDet("vmdk", vmdk, VMDK)

	qcow := make([]byte, 64)
	copy(qcow[:4], []byte{'Q', 'F', 'I', 0xfb})
	binary.BigEndian.PutUint32(qcow[4:8], 2)
	assertDet("qcow2", qcow, QCOW)

	vdi := make([]byte, 128)
	binary.LittleEndian.PutUint32(vdi[64:68], 0xBEDA107F)
	binary.LittleEndian.PutUint32(vdi[68:72], 0x00010001)
	assertDet("vdi", vdi, VDI)

	dmg0 := make([]byte, 512)
	copy(dmg0[:4], "koly")
	binary.BigEndian.PutUint32(dmg0[4:8], 4)
	binary.BigEndian.PutUint32(dmg0[8:12], 512)
	assertDet("dmg_offset0", dmg0, DMG)

	dmgEOF := make([]byte, 1024)
	copy(dmgEOF[512:], dmg0)
	assertDet("dmg_eof", dmgEOF, DMG)

	vhd := make([]byte, 1024)
	copy(vhd[512:520], "conectix")
	binary.BigEndian.PutUint32(vhd[524:528], 0x00010000)
	assertDet("vhd", vhd, VHD)

	nrg := make([]byte, 1024)
	copy(nrg[1012:1016], "NER5")
	binary.BigEndian.PutUint64(nrg[1016:1024], 512)
	assertDet("nrg", nrg, NRG)

	mdf := make([]byte, 17*2448)
	sec16 := 16 * 2448
	copy(mdf[sec16:sec16+12], []byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00})
	mdf[sec16+16] = 1
	copy(mdf[sec16+17:sec16+22], "CD001")
	mdf[sec16+22] = 1
	assertDet("mdf", mdf, MDF)

	jffs := make([]byte, 64)
	binary.LittleEndian.PutUint16(jffs[0:2], 0x1985)
	binary.LittleEndian.PutUint16(jffs[2:4], 0xE001)
	binary.LittleEndian.PutUint32(jffs[4:8], 43)
	binary.LittleEndian.PutUint32(jffs[8:12], ^crc32.Update(0xffffffff, crc32.IEEETable, jffs[:8]))
	assertDet("jffs2_valid", jffs, JFFS2)

	badJffs := append([]byte(nil), jffs...)
	badJffs[8] ^= 1
	assertDet("jffs2_bad_crc", badJffs, Invalid)

	extfs := make([]byte, 2048)
	binary.LittleEndian.PutUint32(extfs[1024:1028], 1024)
	binary.LittleEndian.PutUint32(extfs[1028:1032], 4096)
	binary.LittleEndian.PutUint32(extfs[1056:1060], 8192)
	binary.LittleEndian.PutUint32(extfs[1064:1068], 1024)
	binary.LittleEndian.PutUint16(extfs[1080:1082], 0xEF53)
	assertDet("extfs", extfs, ExtFS)

	ufs := make([]byte, 16384)
	binary.LittleEndian.PutUint32(ufs[8192+48:8192+52], 8192)
	binary.LittleEndian.PutUint32(ufs[8192+1372:8192+1376], 0x00011954)
	assertDet("ufs", ufs, UFS)

	buildOLE := func(clsid0 byte) []byte {
		buf := make([]byte, 1024)
		copy(buf[0:8], []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1})
		binary.LittleEndian.PutUint16(buf[30:32], 9)
		binary.LittleEndian.PutUint32(buf[48:52], 0)
		buf[512+66] = 5
		buf[512+80] = clsid0
		copy(buf[512+81:512+96], []byte{0x10, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46})
		return buf
	}
	assertDet("msi", buildOLE(0x84), MSI)
	assertDet("non_msi_ole2", buildOLE(0x11), Invalid)

	assertDet("shar", []byte("#!/bin/sh\n# This is a shell archive.\n"), Shar)

	inno := append([]byte{'z', 'l', 'b', 0x1a, 0x78, 0xda}, make([]byte, 32)...)
	assertDet("innosetup_stream", inno, InnoSetup)
	assertDet("innosetup_pe", append(buildTestPE(".rdata", []byte("stub")), inno...), InnoSetup)

	nsis := make([]byte, 64)
	copy(nsis[4:20], []byte{0xef, 0xbe, 0xad, 0xde, 'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't'})
	binary.LittleEndian.PutUint32(nsis[20:24], 32)
	binary.LittleEndian.PutUint32(nsis[24:28], 64)
	assertDet("nsis_pe", append(buildTestPE(".rdata", []byte("stub")), nsis...), NullSoftInstaller)

	cab := make([]byte, 64)
	copy(cab[:8], "MSCF\x00\x00\x00\x00")
	binary.LittleEndian.PutUint32(cab[8:12], 64)
	binary.LittleEndian.PutUint32(cab[16:20], 44)
	cab[24], cab[25] = 3, 1
	binary.LittleEndian.PutUint16(cab[26:28], 1)
	binary.LittleEndian.PutUint16(cab[28:30], 1)
	assertDet("cab_pe_rsrc", buildTestPE(".rsrc", cab), CAB)
}
