# IDArc Go Port

Modern, zero-dependency Go port and extension of Jürgen Peters' classic **IDArc** archive identification tool, identifying classic DOS/Unix/Amiga archives, self-extracting executables (DOS MZ, Win16 NE, Win32/Win64 PE), modern compressors, installers, filesystems, and disk images.

## Building & Testing

```bash
go build .
go vet ./...
go test ./...
```

## CLI Usage

```bash
./idarc <archive_file>
./idarc --help
```

### Examples

```bash
./idarc archive.zip
./idarc backup.rar
./idarc data.tar.gz
./idarc disk.iso
```

### Output

The CLI prints the archive type name, optional multi-volume / AV-locked status flags (for ARJ, RAR v4/v5, and ACE), and exits with the numeric `ArchiveType` ID:

```
Archive type = ZIP (2)
Archive type = RAR  (multiple volume archive) (15)
Archive type = 7z (180)
```

### Exit Codes

- `0` — Help/usage printed (`-h`, `--help`, or no arguments)
- `1–221` — Identified archive/format type ID (run `idarc --help` for the complete table)
- `251` — Unknown / invalid archive (`idarc.Invalid`)
- `255` — File not found or unreadable / non-regular file (`idarc.FileNotFound`)

## Go Library Usage

```go
package main

import (
	"fmt"
	"os"

	"github.com/sourcekris/idarc/lib/idarc"
)

func main() {
	res, err := idarc.IdentifyFile("archive.tar.gz")
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s (%d) mv=%v av=%v\n", res.Type.String(), res.Type, res.MultipleVolume, res.AV)

	// Or identify directly from an io.ReaderAt without touching disk:
	f, _ := os.Open("installer.exe")
	defer f.Close()
	fi, _ := f.Stat()
	res2 := idarc.IdentifyReader(f, fi.Size(), "installer.exe")
	fmt.Println(res2.Type)
}
```

Low-level system/filesystem/disk-image, executable overlay, and bounded SFX scanners are also exported directly:
- `idarc.DetectSystem(r io.ReaderAt, size int64) (ArchiveType, string, bool)`
- `idarc.DetectSystemSFX(r io.ReaderAt, size int64, overlayOffsets []int64) (ArchiveType, string, int64, bool)`
- `idarc.ExecutableOverlayOffsets(r io.ReaderAt, size int64) []int64`

## Supported Format Categories

- **Common & Modern Compressors:** ZIP, PKZip6/BZip2, RAR (v1.4/v4/v5), 7z, TAR (ustar/GNU/V7), GZIP, TGZ, Unix `compress` 4.3, BZip2, BZip, Zstandard, LZ4, Mozilla LZ4, Snappy Framed, LZO/LZOP, LRZIP, RZIP, ZPAQ, PAR2
- **Classic Retro Archives:** ARC, PAK, ARC+, HYP, ARJ/SARJ, LZH, LHark, LZS, PUT, MAR, MAR Utility, MeltingPot, ZOO, HA, HAP, SQZ, SQWEZ, HPack, ACE, UC2, DWC (including NUL-padded SFX), LBR (LUDEF5), DMS, StuffIt, UHARC, UHBC, AIN, SKY, YAC, Arhangel, MSXiE, X1, ESP, NaShrink, Quantum, Codec, NSQ, NuLIB, CrossePAC, SAPCAR, PPMD, ProPack, QFC, Szip, CPZ (CRC-32), BSN/BSA, ARX, PFT (v2/v3), ZAR, RKive (SHA-1), ARG, Crush (uncompressed & ZIP/ARJ/LZH/ZOO/HA), and many more
- **Installers & Packages:** Microsoft CAB (including PE `.rsrc` IExpress), MSI, CHM, WIM, RPM, NSIS, Inno Setup, InstallShield / InstallShield CAB / Z, Unix `shar`
- **Filesystems & Disk Images:** ISO 9660, UDF, SquashFS, CramFS, ROMFS, JFFS2, ext2/ext3/ext4, UFS, Apple DMG, VHD, VHDX, VMDK, QCOW/QCOW2, VDI, Nero NRG, Alcohol MDF, WinImage
- **DOS EXE Packers & Images:** AINEXE, UCEXE, LZExe, PKLite, Diet, TinyProg, WWPack, aPackage, GIF, JFIF, HSI

> Type IDs `1–189` preserve the original IDArc v2.15.01 numbering (with some obscure/unreliable 1990s IDs reserved rather than heuristic-guessed to avoid false positives). Type IDs `190–221` cover modern extensions.

## Original Source

Based on IDArc v2.15.01 / `idpacker.pas` v3.15.01 by Jürgen Peters. Original Turbo/Free Pascal sources are preserved on the `original-pascal-version` branch.
