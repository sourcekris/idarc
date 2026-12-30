package idarc

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func buildTestDOSMZ(pages, lastPage uint16, overlay []byte) []byte {
	imgSize := int(pages) * 512
	if lastPage != 0 {
		imgSize = (int(pages)-1)*512 + int(lastPage)
	}
	if imgSize < 64 {
		imgSize = 64
	}
	buf := make([]byte, imgSize)
	buf[0], buf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint16(buf[2:4], lastPage)
	binary.LittleEndian.PutUint16(buf[4:6], pages)
	binary.LittleEndian.PutUint16(buf[8:10], 4) // 64-byte header (4 paragraphs)
	return append(buf, overlay...)
}

func buildTestWin16NE(withReloc bool, overlay []byte) []byte {
	const neOff = 0x80
	const alignShift = 9 // 512-byte sectors
	const segSec = 1     // segment starts at offset 512
	const segLen = 128

	imgEnd := (segSec << alignShift) + segLen
	if withReloc {
		imgEnd += 2 + 2*8 // 2 relocation entries (18 bytes)
	}
	buf := make([]byte, imgEnd)
	buf[0], buf[1] = 'M', 'Z'
	// Deliberately small DOS stub (512 bytes) to verify NE parsing ignores DOS stub size.
	binary.LittleEndian.PutUint16(buf[2:4], 0)
	binary.LittleEndian.PutUint16(buf[4:6], 1)
	binary.LittleEndian.PutUint16(buf[8:10], 4)
	binary.LittleEndian.PutUint32(buf[60:64], neOff)

	buf[neOff], buf[neOff+1] = 'N', 'E'
	binary.LittleEndian.PutUint16(buf[neOff+0x1C:neOff+0x1E], 1)          // segCount = 1
	binary.LittleEndian.PutUint16(buf[neOff+0x22:neOff+0x24], 64)         // segTabRel = 64
	binary.LittleEndian.PutUint16(buf[neOff+0x24:neOff+0x26], 72)         // resTabRel
	binary.LittleEndian.PutUint16(buf[neOff+0x26:neOff+0x28], 72)         // rnameTabRel (empty res table)
	binary.LittleEndian.PutUint16(buf[neOff+0x32:neOff+0x34], alignShift) // alignShift

	segEnt := buf[neOff+64 : neOff+72]
	binary.LittleEndian.PutUint16(segEnt[0:2], segSec)
	binary.LittleEndian.PutUint16(segEnt[2:4], segLen)
	if withReloc {
		binary.LittleEndian.PutUint16(segEnt[4:6], 0x0100) // has relocations
		relOff := (segSec << alignShift) + segLen
		binary.LittleEndian.PutUint16(buf[relOff:relOff+2], 2)
	}

	return append(buf, overlay...)
}

func TestExecutableOverlayCalculation(t *testing.T) {
	t.Run("dos_mz_lastpage_zero", func(t *testing.T) {
		// 2 full pages (lastPage == 0) => exact size is 1024 (NOT 512!).
		data := buildTestDOSMZ(2, 0, []byte("PK\x03\x04payload"))
		isEx, imgEnd := executableInfo(bytes.NewReader(data), int64(len(data)), "sfx.exe")
		if !isEx || imgEnd != 1024 {
			t.Fatalf("executableInfo = (%v, %d), want (true, 1024)", isEx, imgEnd)
		}
		res := IdentifyReader(bytes.NewReader(data), int64(len(data)), "sfx.exe")
		if res.Type != ZIP {
			t.Fatalf("IdentifyReader DOS MZ ZIP SFX = %v, want ZIP", res.Type)
		}
	})

	t.Run("dos_mz_lastpage_nonzero", func(t *testing.T) {
		// 2 pages, lastPage = 100 => (2-1)*512 + 100 = 612.
		data := buildTestDOSMZ(2, 100, []byte("PK\x03\x04payload"))
		isEx, imgEnd := executableInfo(bytes.NewReader(data), int64(len(data)), "sfx.exe")
		if !isEx || imgEnd != 612 {
			t.Fatalf("executableInfo = (%v, %d), want (true, 612)", isEx, imgEnd)
		}
		res := IdentifyReader(bytes.NewReader(data), int64(len(data)), "sfx.exe")
		if res.Type != ZIP {
			t.Fatalf("IdentifyReader DOS MZ ZIP SFX = %v, want ZIP", res.Type)
		}
	})

	t.Run("pe_with_and_without_overlay", func(t *testing.T) {
		peNoOverlay := buildTestPE(".rdata", []byte("plain"))
		isEx, imgEnd := executableInfo(bytes.NewReader(peNoOverlay), int64(len(peNoOverlay)), "app.exe")
		if !isEx || imgEnd != int64(len(peNoOverlay)) {
			t.Fatalf("PE no overlay: (%v, %d), want (true, %d)", isEx, imgEnd, len(peNoOverlay))
		}
		if ovs := ExecutableOverlayOffsets(bytes.NewReader(peNoOverlay), int64(len(peNoOverlay))); len(ovs) != 0 {
			t.Fatalf("PE no overlay offsets = %v, want empty", ovs)
		}

		peWithOverlay := append(append([]byte(nil), peNoOverlay...), []byte("PK\x03\x04hello")...)
		if ovs := ExecutableOverlayOffsets(bytes.NewReader(peWithOverlay), int64(len(peWithOverlay))); len(ovs) != 1 || ovs[0] != int64(len(peNoOverlay)) {
			t.Fatalf("PE with overlay offsets = %v, want [%d]", ovs, len(peNoOverlay))
		}
		isEx, imgEnd = executableInfo(bytes.NewReader(peWithOverlay), int64(len(peWithOverlay)), "sfx.exe")
		if !isEx || imgEnd != int64(len(peNoOverlay)) {
			t.Fatalf("PE with overlay: (%v, %d), want (true, %d)", isEx, imgEnd, len(peNoOverlay))
		}
		res := IdentifyReader(bytes.NewReader(peWithOverlay), int64(len(peWithOverlay)), "sfx.exe")
		if res.Type != ZIP {
			t.Fatalf("PE ZIP SFX = %v, want ZIP", res.Type)
		}
	})

	t.Run("win16_ne_with_and_without_relocs", func(t *testing.T) {
		for _, reloc := range []bool{false, true} {
			neNoOverlay := buildTestWin16NE(reloc, nil)
			isEx, imgEnd := executableInfo(bytes.NewReader(neNoOverlay), int64(len(neNoOverlay)), "win16.exe")
			if !isEx || imgEnd != int64(len(neNoOverlay)) {
				t.Fatalf("NE (reloc=%v) no overlay: (%v, %d), want (true, %d)", reloc, isEx, imgEnd, len(neNoOverlay))
			}

			neSFX := buildTestWin16NE(reloc, []byte("PK\x03\x04win16zip"))
			if ovs := ExecutableOverlayOffsets(bytes.NewReader(neSFX), int64(len(neSFX))); len(ovs) != 1 || ovs[0] != int64(len(neNoOverlay)) {
				t.Fatalf("NE (reloc=%v) overlay offsets = %v, want [%d]", reloc, ovs, len(neNoOverlay))
			}
			res := IdentifyReader(bytes.NewReader(neSFX), int64(len(neSFX)), "win16sfx.exe")
			if res.Type != ZIP {
				t.Fatalf("NE (reloc=%v) ZIP SFX = %v, want ZIP", reloc, res.Type)
			}
		}
	})

	t.Run("isexe_exesize_on_disk_and_nonregular_rejection", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "test.exe")
		data := buildTestDOSMZ(2, 0, []byte("PK\x03\x04disk"))
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}

		isEx, sz, err := IsExe(p)
		if err != nil || !isEx || sz != 1024 {
			t.Fatalf("IsExe = (%v, %d, %v), want (true, 1024, nil)", isEx, sz, err)
		}
		sz2, err := ExeSize(p)
		if err != nil || sz2 != 1024 {
			t.Fatalf("ExeSize = (%d, %v), want (1024, nil)", sz2, err)
		}

		// Directory must be rejected cleanly by all file-based entry points.
		if _, err := IdentifyFile(dir); err == nil {
			t.Fatalf("IdentifyFile(dir) unexpectedly succeeded")
		}
		if _, err := NewDetector(dir); err == nil {
			t.Fatalf("NewDetector(dir) unexpectedly succeeded")
		}
		if _, _, err := IsExe(dir); err == nil {
			t.Fatalf("IsExe(dir) unexpectedly succeeded")
		}
		if _, err := ExeSize(dir); err == nil {
			t.Fatalf("ExeSize(dir) unexpectedly succeeded")
		}
	})
}
