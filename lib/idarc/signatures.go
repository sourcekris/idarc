package idarc

import "bytes"

// Signature describes a fixed-offset magic byte signature in the archive payload.
// Offset is 0-indexed (negative means match anywhere in IDStr).
type Signature struct {
	Pattern []byte
	Offset  int
	Type    ArchiveType
}

// signatures contains high-confidence (primarily 4+ byte or distinct binary)
// signatures verified against original IDArc v3.15.01 (idpacker.pas) and format specs.
var signatures = []Signature{
	// Classic DOS & multi-platform archivers (corrected & deduplicated)
	{Pattern: []byte("HLSQZ"), Offset: 0, Type: SQZ},
	{Pattern: []byte("SQWEZ"), Offset: 0, Type: SQWEZ},
	{Pattern: []byte("HPAK"), Offset: 0, Type: HPack},
	{Pattern: []byte("\x91\x33HF"), Offset: 0, Type: HAP},
	{Pattern: []byte("\xdc\xa7\xc4\xfd"), Offset: 20, Type: ZOO},
	{Pattern: []byte("MDmd"), Offset: 0, Type: MDCD},
	{Pattern: []byte("LM\x1a\x08\x00"), Offset: 0, Type: LIM},
	{Pattern: []byte("LM\x1a\x07\x00"), Offset: 0, Type: LIM},
	{Pattern: []byte("\xd4\x03SB \x00"), Offset: 0, Type: BS2},
	{Pattern: []byte("JRchive"), Offset: 0, Type: JRC},
	{Pattern: []byte("JARCS"), Offset: 0, Type: JArcs},
	{Pattern: []byte("\x1aJar\x1b\x00"), Offset: 14, Type: JAR},
	{Pattern: []byte("PK\x03\x06"), Offset: 0, Type: Sof},
	{Pattern: []byte("XhDr"), Offset: 0, Type: X1},
	{Pattern: []byte("N\xf5F\xe9l\xe5"), Offset: 0, Type: NuLIB},
	{Pattern: []byte("LEOLZW"), Offset: 0, Type: PAKLeo},
	{Pattern: []byte("SChF"), Offset: 0, Type: ChArc},
	{Pattern: []byte("DSIGDCC"), Offset: 0, Type: CrossePAC},
	{Pattern: []byte("\x1f\x9f\x4a\x10\x0a"), Offset: 0, Type: Freeze},
	{Pattern: []byte("\xa8MP\xa8"), Offset: 0, Type: KBoom},
	{Pattern: []byte("Dirk Paehl"), Offset: 0, Type: DPA},
	{Pattern: []byte("ESP>"), Offset: 0, Type: ESP},
	{Pattern: []byte("\x01ZPK\x01"), Offset: 0, Type: ZPack},
	{Pattern: []byte("-H2O"), Offset: 0, Type: DRY},
	{Pattern: []byte("MSCF\x00\x00\x00\x00"), Offset: 0, Type: CAB},
	{Pattern: []byte("FOXSQZ"), Offset: 0, Type: FOXSQZ},
	{Pattern: []byte(",AR7"), Offset: 0, Type: AR7},
	{Pattern: []byte("PPMZ"), Offset: 0, Type: PPMZ},
	{Pattern: []byte("SZDD\x88\xf0\x27\x33"), Offset: 0, Type: MSCompress},
	{Pattern: []byte("KWAJ\x88\xf0\x27\xd1"), Offset: 0, Type: MSCompress},
	{Pattern: []byte("SZ \x88\xf0\x27\x33"), Offset: 0, Type: MSCompress},
	{Pattern: []byte("MP3\x1a"), Offset: 0, Type: MP3},
	{Pattern: []byte("OZ\xdd"), Offset: 0, Type: ZET},
	{Pattern: []byte("\x65\x5d\x13\x8c\x08\x01\x03\x00"), Offset: 0, Type: TSComp},
	{Pattern: []byte("gW\x04\x01"), Offset: 0, Type: ARQ},
	{Pattern: []byte("OctSqu"), Offset: 3, Type: Squash},
	{Pattern: []byte("\x05\x01\x01\x00"), Offset: 0, Type: Terse},
	{Pattern: []byte("SIT!"), Offset: 0, Type: Stuffit},
	{Pattern: []byte("StuffIt (c)1997-"), Offset: 0, Type: Stuffit},
	{Pattern: []byte("\x01\x08\x0b\x08\xef\x00\x9e\x32\x30\x36\x31"), Offset: 0, Type: PUCrunch},
	{Pattern: []byte("\x03AB2"), Offset: 0, Type: ABComp},
	{Pattern: []byte("\x89LZO\x00\x0d\x0a\x1a\x0a"), Offset: 0, Type: LZO},
	{Pattern: []byte("\x13\x5d\x65\x8c"), Offset: 0, Type: InstallShieldZ},
	{Pattern: []byte("ULEB\x0a"), Offset: 0, Type: RAX},
	{Pattern: []byte("ULEB\x00"), Offset: 0, Type: Xtreme},
	{Pattern: []byte("\x40\xe2\x01\x00"), Offset: 0, Type: PackMagic},
	{Pattern: []byte("Ora "), Offset: 0, Type: ELI},
	{Pattern: []byte("UC2\x1a"), Offset: 0, Type: UC2},
	{Pattern: []byte("UC2SFX Header"), Offset: 0, Type: UC2},
	{Pattern: []byte("MAR\x80file"), Offset: 0, Type: MARUtilityFile},
	{Pattern: []byte("MAR\x80fold"), Offset: 0, Type: MARUtilityFolder},
	{Pattern: []byte("MAr0"), Offset: 0, Type: MeltingPotArchiver},
	{Pattern: []byte("BIX0"), Offset: 0, Type: BIX},
	{Pattern: []byte("Blink"), Offset: 0, Type: Blink},
	{Pattern: []byte("IMP\n"), Offset: 0, Type: IMP},
	{Pattern: []byte("ChfLZ"), Offset: 3, Type: ChiefLZA},
	{Pattern: []byte{0x00, 0x50, 0x00, 0x14}, Offset: 0, Type: PFT},
	{Pattern: []byte("xpa\x00\x01"), Offset: 0, Type: XPA32},
	{Pattern: []byte("GCAX"), Offset: 0, Type: GCA},

	// High-confidence formats ported from original IDArc (idpacker.pas v3.15.01)
	{Pattern: []byte("\x1aFC\x1a"), Offset: 0, Type: QFC},
	{Pattern: []byte("\x1aQF\x1a"), Offset: 0, Type: QFC},
	{Pattern: []byte("RNC\x01"), Offset: 0, Type: ProPack},
	{Pattern: []byte("RNC\x02"), Offset: 0, Type: ProPack},
	{Pattern: []byte("sTaC"), Offset: 0, Type: LZS221},
	{Pattern: []byte("0123456789012345BZh91AY&SY"), Offset: 0, Type: EXP1},
	{Pattern: []byte("\x00\x9enrv\xff"), Offset: 0, Type: NRV},
	{Pattern: []byte("\x73\xb2\x90\xf4"), Offset: 0, Type: Sq},
	{Pattern: []byte("PHILIPP"), Offset: 0, Type: Par},
	{Pattern: []byte("# CAR archive header"), Offset: 0, Type: SAPCAR},
	{Pattern: []byte("CAR 2.00RG"), Offset: 0, Type: SAPCAR},
	{Pattern: []byte("ISc("), Offset: 0, Type: InstallShieldCAB},
	{Pattern: []byte("BH\x05\x07"), Offset: 0, Type: BlakHole},
	{Pattern: []byte("(C) STEPANYUK"), Offset: 1, Type: ARSSfx},
	{Pattern: []byte("AKT32"), Offset: 0, Type: AKT32},
	{Pattern: []byte("MSTSM"), Offset: 0, Type: NPack},
	{Pattern: []byte("\x8f\xaf\xac\x84"), Offset: 0, Type: PPMD},
	{Pattern: []byte("\xed\xab\xee\xdb"), Offset: 0, Type: RPM},
	{Pattern: []byte("ZZ \x00\x00"), Offset: 0, Type: ZZip},
	{Pattern: []byte("\x04TPAC\x03"), Offset: 0, Type: TPac},
	{Pattern: []byte("Ai\x01\x01\x00"), Offset: 0, Type: Ai},
	{Pattern: []byte("Ai\x01\x00\x00"), Offset: 0, Type: Ai},
	{Pattern: []byte("Ai\x02\x00"), Offset: 0, Type: Ai32},
	{Pattern: []byte("Ai\x02\x01"), Offset: 0, Type: Ai32},
	{Pattern: []byte("DMS!"), Offset: 0, Type: DMS},
	{Pattern: []byte("\x8f\xaf\xac\x8c"), Offset: 0, Type: EPC},
	{Pattern: []byte("rdqx"), Offset: 0, Type: ReDuq},
	{Pattern: []byte("WINIMAGE"), Offset: 3, Type: WinImage},
	{Pattern: []byte("CMP0CMP"), Offset: 0, Type: Compressia},
	{Pattern: []byte("SZ\x0a\x04"), Offset: 0, Type: Szip},
	{Pattern: []byte("GIF87a"), Offset: 0, Type: GIF},
	{Pattern: []byte("GIF89a"), Offset: 0, Type: GIF},
	{Pattern: []byte("hsi1"), Offset: 0, Type: HSI},
	{Pattern: []byte("\xffBSG"), Offset: 0, Type: BSN},
	{Pattern: []byte("\xffBSG"), Offset: 1, Type: BSN},
	{Pattern: []byte("\xffBSG"), Offset: 3, Type: BSN},
	{Pattern: []byte("\x1a\x03Descript"), Offset: 0, Type: BTS},
	{Pattern: []byte("\x1b\x03Descript"), Offset: 0, Type: BTS},
}

func (d *Detector) matchSignatures() ArchiveType {
	for _, sig := range signatures {
		if sig.Offset >= 0 {
			end := sig.Offset + len(sig.Pattern)
			if end <= len(d.IDStr) && bytes.Equal(d.IDStr[sig.Offset:end], sig.Pattern) {
				return sig.Type
			}
		} else if bytes.Contains(d.IDStr, sig.Pattern) {
			return sig.Type
		}
	}
	return Invalid
}
