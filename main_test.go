package main

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sourcekris/idarc/lib/idarc"
)

func TestCLIRun(t *testing.T) {
	t.Run("help_and_no_args", func(t *testing.T) {
		for _, args := range [][]string{{}, {"-h"}, {"--help"}} {
			var out, errOut bytes.Buffer
			code := run(args, &out, &errOut)
			if code != 0 {
				t.Fatalf("run(%v) exit code = %d, want 0", args, code)
			}
			if !strings.Contains(out.String(), "ZIP") || !strings.Contains(out.String(), "251.") {
				t.Fatalf("help output missing expected type table: %q", out.String())
			}
			if errOut.Len() != 0 {
				t.Fatalf("unexpected stderr: %q", errOut.String())
			}
		}
	})

	t.Run("missing_file_and_directory", func(t *testing.T) {
		dir := t.TempDir()
		for _, p := range []string{filepath.Join(dir, "does-not-exist.zip"), dir} {
			var out, errOut bytes.Buffer
			code := run([]string{p}, &out, &errOut)
			if code != int(idarc.FileNotFound) {
				t.Fatalf("run(%q) exit code = %d, want %d", p, code, idarc.FileNotFound)
			}
			if errOut.Len() == 0 {
				t.Fatalf("expected error message on stderr for %q", p)
			}
		}
	})

	t.Run("zip_and_arj_mv_av", func(t *testing.T) {
		dir := t.TempDir()

		zipPath := filepath.Join(dir, "sample.zip")
		if err := os.WriteFile(zipPath, append([]byte("PK\x03\x04"), make([]byte, 32)...), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		if code := run([]string{zipPath}, &out, &errOut); code != int(idarc.ZIP) {
			t.Fatalf("ZIP exit code = %d, want %d", code, idarc.ZIP)
		}
		if got := strings.TrimSpace(out.String()); got != "Archive type = ZIP (2)" {
			t.Fatalf("ZIP stdout = %q, want %q", got, "Archive type = ZIP (2)")
		}

		// Valid CRC-32 ARJ with MV (0x04) + AV (0x40) flags set.
		hdr := make([]byte, 34)
		hdr[0] = 30
		hdr[4] = 0x44
		var arj bytes.Buffer
		arj.Write([]byte{0x60, 0xea})
		_ = binary.Write(&arj, binary.LittleEndian, uint16(len(hdr)))
		arj.Write(hdr)
		_ = binary.Write(&arj, binary.LittleEndian, crc32.ChecksumIEEE(hdr))

		arjPath := filepath.Join(dir, "multi.arj")
		if err := os.WriteFile(arjPath, arj.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		if code := run([]string{arjPath}, &out, &errOut); code != int(idarc.ARJ) {
			t.Fatalf("ARJ exit code = %d, want %d", code, idarc.ARJ)
		}
		want := "Archive type = ARJ  (multiple volume archive + AV-secured/locked) (8)"
		if got := strings.TrimSpace(out.String()); got != want {
			t.Fatalf("ARJ stdout = %q, want %q", got, want)
		}
	})
}
