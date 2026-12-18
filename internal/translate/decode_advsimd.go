package translate

// Decoding of the Advanced SIMD and floating-point space the translator
// runs natively: the ARMv8.0-A AdvSIMD instructions (moves, logic, permutes,
// arithmetic, shifts, floating point) and the structure loads and stores,
// plus the d0t product extension the kernel's ISA enables.
//
// A copied instruction's V registers are the host's V registers, so the
// instruction runs on the host as it is encoded, exactly as the guest
// would encode it; the decoder's job is only to recognise the encodings
// kwemu implements and set the insn's register fields. Every other
// encoding (crypto, later architecture versions, reserved) is left to
// kwemu, which raises its ILLEGAL or executes it.

// features is which optional instructions the guest's ISA enables
// (unkernel's kw_set_isa; the kernel's kw.isa=armv8,+atomics).
type features byte

const (
	featLSE features = 1 << iota
	featDotProd
)

// isa is the guest's instruction set as the kernel's kw.isa= sets it:
// armv8,+atomics (arm/wasm/kernel/cpu.c kw_isa_param: "armv8" clears
// every feature, "+atomics" sets KW_ISA_LSE). The dot product extension
// has no name in kw.isa=, so it stays off: SDOT/UDOT are left to kwemu,
// which raises ILLEGAL for them, as the guest expects. A kernel without
// the command line enables every implemented feature (dot product
// included), which this is a subset of.
var isa = featLSE

// decodeSIMD decodes a data-processing SIMD&FP instruction (op0 = x111,
// w&0x0e000000 == 0x0e000000): the scalar floating-point instructions
// decodeFP takes, the AdvSIMD ones below, and the crypto space and later
// versions' encodings, which are left to kwemu.
// simdMask selects the AdvSIMD data-processing families translated:
// bit 0 copy (vector), 1 table, 2 permute, 3 ext, 4 modified immediate,
// 5 logical, 6 arithmetic (vector), 7 scalar copy, 8 arithmetic (scalar).
// All bits set normally; SetSIMDMask lets diagnostics clear them.
var simdMask uint32 = ^uint32(0)

// SetSIMDMask sets which AdvSIMD data-processing families decodeSIMD
// translates; the others are left to kwemu.
func SetSIMDMask(m uint32) { simdMask = m }

const (
	simdCopy = 1 << iota
	simdTable
	simdPermute
	simdExt
	simdModImm
	simdLogical
	simdArithV
	simdScalarCopy
	simdArithS
	simdStruct // bit 9: structure loads/stores (LD1..ST4, LD1R..LD4R)
)

func decodeSIMD(i *insn) {
	w := i.word
	if decodeFP(i) {
		return
	}
	top := w >> 28
	// The crypto extensions: op0 = 1100 (SHA3, SHA512), 0100 (AES, SHA1),
	// 0110 (SHA256). kwemu implements them, the translator does not, and
	// kwemu raises ILLEGAL for later versions' neighbours in the same
	// encodings: all of the space is kwemu's.
	if top == 0b1100 || w&0xff3e0c00 == 0x4e280800 || w&0xff208c00 == 0x5e000000 || w&0xff3e0c00 == 0x5e280800 {
		return
	}
	if top&0b1000 != 0 {
		return
	}
	if top&1 != 0 { // AdvSIMD scalar (01x1)
		if w&0xdfe08400 == 0x5e000400 { // scalar copy: DUP (element)
			if simdMask&simdScalarCopy == 0 {
				return
			}
			decodeSIMDScalarCopy(i)
		} else {
			if simdMask&simdArithS == 0 {
				return
			}
			decodeSIMDArith(i, true)
		}
		return
	}
	// AdvSIMD vector (0xx0).
	switch {
	case w&0x9fe08400 == 0x0e000400: // copy: DUP, INS, UMOV, SMOV
		if simdMask&simdCopy == 0 {
			return
		}
		decodeSIMDVectorCopy(i)
	case w&0xbf208c00 == 0x0e000000: // table lookup: TBL, TBX
		if simdMask&simdTable == 0 {
			return
		}
		decodeSIMDTable(i)
	case w&0xbf208c00 == 0x0e000800: // permute: UZP, TRN, ZIP
		if simdMask&simdPermute == 0 {
			return
		}
		decodeSIMDPermute(i)
	case w&0xbf208400 == 0x2e000000: // extract: EXT
		if simdMask&simdExt == 0 {
			return
		}
		decodeSIMDExt(i)
	case w&0x9ff80400 == 0x0f000400: // modified immediate: MOVI, MVNI, ORR, BIC, FMOV
		if simdMask&simdModImm == 0 {
			return
		}
		decodeSIMDModifiedImm(i)
	case w&0x9f20fc00 == 0x0e201c00: // three same, logical: AND, BIC, ORR, ORN, EOR, BSL, BIT, BIF
		if simdMask&simdLogical == 0 {
			return
		}
		i.copy()
	default:
		if simdMask&simdArithV == 0 {
			return
		}
		decodeSIMDArith(i, false)
	}
}

// decodeSIMDScalarCopy is DUP (element), scalar form: Vd = Vn.Ts[index]
// (0 1 0 11110000 imm5 000001 Rn Rd).
func decodeSIMDScalarCopy(i *insn) {
	w := i.word
	if bits(w, 29, 29) != 0 || bits(w, 14, 11) != 0 { // U, imm4: kwemu refuses them
		return
	}
	imm5 := bits(w, 20, 16)
	if _, _, ok := simdSizeIndex(imm5); !ok {
		return
	}
	i.copy()
	i.zeroUpper = true // scalar result: the rest of the register is zero (kwemu's setVd)
}

// simdSizeIndex decodes imm5 of the AdvSIMD copy instructions: the element
// size (log2 bytes) is the position of its lowest set bit, the index the
// bits above: imm5 = x0000 is reserved; size 3 is a 64-bit element (index 0).
func simdSizeIndex(imm5 uint32) (size, index uint32, ok bool) {
	if imm5&15 == 0 {
		return 0, 0, false
	}
	for imm5>>size&1 == 0 {
		size++
	}
	return size, imm5 >> (size + 1), true
}

// decodeSIMDVectorCopy is the vector forms of the AdvSIMD copy
// instructions (0 Q op 01110000 imm5 imm4 0 Rn Rd): DUP (element), DUP
// (general), INS, SMOV, UMOV.
func decodeSIMDVectorCopy(i *insn) {
	w := i.word
	q := bits(w, 30, 30)
	op := bits(w, 29, 29)
	imm5 := bits(w, 20, 16)
	imm4 := bits(w, 14, 11)
	size, _, ok := simdSizeIndex(imm5)
	if !ok {
		return
	}
	if op == 1 { // INS (element): Vd.Ts[index] = Vn.Ts[index2]
		if q == 1 {
			i.copy()
		}
		return
	}
	switch imm4 {
	case 0b0000, 0b0001: // DUP (element), DUP (general)
		if size == 3 && q == 0 {
			return
		}
		if imm4 == 0b0001 {
			i.copy(fRn)
		} else {
			i.copy()
		}
	case 0b0011: // INS (general)
		if q == 1 {
			i.copy(fRn)
		}
	case 0b0101: // SMOV
		if size == 3 || (size == 2 && q == 0) {
			return
		}
		i.copy(fRd)
	case 0b0111: // UMOV
		if (q == 1 && size != 3) || (q == 0 && size == 3) {
			return
		}
		i.copy(fRd)
	}
}

// decodeSIMDTable is TBL, TBX (0 Q 001110 op2 0 Rm 0 len op 00 Rn Rd;
// op2 = 00): each byte of Vm indexes the bytes of len + 1 table registers
// Vn, Vn+1, ...
func decodeSIMDTable(i *insn) {
	w := i.word
	if bits(w, 23, 22) != 0 {
		return
	}
	i.copy()
}

// decodeSIMDPermute is UZP1/2, TRN1/2, ZIP1/2 (0 Q 001110 size 0 Rm 0
// opcode 10 Rn Rd; opcode<2> selects the second form, opcode<1:0> 01 UZP,
// 10 TRN, 11 ZIP; 000, 100 and size = 11 with Q = 0 are unallocated).
func decodeSIMDPermute(i *insn) {
	w := i.word
	q := bits(w, 30, 30)
	size := bits(w, 23, 22)
	opcode := bits(w, 14, 12)
	if opcode&3 == 0 || (size == 3 && q == 0) {
		return
	}
	i.copy()
}

// decodeSIMDExt is EXT (0 Q 101110 op2 0 Rm 0 imm4 0 Rn Rd; op2 = 00):
// bytes imm4 .. of Vm:Vn; Q = 0 with imm4<3> set is reserved.
func decodeSIMDExt(i *insn) {
	w := i.word
	q := bits(w, 30, 30)
	imm4 := bits(w, 14, 11)
	if bits(w, 23, 22) != 0 || (q == 0 && imm4 >= 8) {
		return
	}
	i.copy()
}

// decodeSIMDModifiedImm is the AdvSIMD modified immediate (0 Q op 0111100000
// abc cmode o2 1 defgh Rd): MOVI, MVNI, ORR (immediate), BIC (immediate),
// FMOV (vector, immediate). o2 = 1 is FMOV (half precision, FEAT_FP16) and
// stays kwemu's; op = 1 with cmode 1111 is FMOV (double) with Q = 1 and
// unallocated with Q = 0.
func decodeSIMDModifiedImm(i *insn) {
	w := i.word
	if bits(w, 11, 11) == 1 {
		return
	}
	if bits(w, 15, 12) == 15 && bits(w, 29, 29) == 1 && bits(w, 30, 30) == 0 {
		return
	}
	i.copy()
}

// tsKind is an AdvSIMD three-same instruction kind as the Arm ARM tables
// give it: the element sizes allowed in the vector form (bit i: size i:
// 8, 16, 32, 64 bits) and in the scalar form, and whether it combines
// pairs of lanes (ADDP, [SU]{MAX,MIN}P).
type tsKind struct {
	vec, scal uint32
	pair      bool
}

const (
	szAll  = 0b1111
	szNoD  = 0b0111 // 8, 16, 32 bits
	szHS   = 0b0110 // 16, 32 bits
	szB    = 0b0001 // 8 bits
	szD    = 0b1000 // 64 bits
	szNone = 0
)

// The integer three-same kinds by opcode<15:11> and U.
var tsKinds = map[uint32]tsKind{
	0b00000: {vec: szNoD, scal: szNone}, // SHADD, UHADD
	0b00001: {vec: szAll, scal: szAll},  // SQADD, UQADD
	0b00010: {vec: szNoD, scal: szNone}, // SRHADD, URHADD
	0b00100: {vec: szNoD, scal: szNone}, // SHSUB, UHSUB
	0b00101: {vec: szAll, scal: szAll},  // SQSUB, UQSUB
	0b00110: {vec: szAll, scal: szD},    // CMGT, CMHI
	0b00111: {vec: szAll, scal: szD},    // CMGE, CMHS
	0b01000: {vec: szAll, scal: szD},    // SSHL, USHL
	0b01001: {vec: szAll, scal: szAll},  // SQSHL, UQSHL
	0b01010: {vec: szAll, scal: szD},    // SRSHL, URSHL
	0b01011: {vec: szAll, scal: szAll},  // SQRSHL, UQRSHL
	0b01100: {vec: szNoD, scal: szNone}, // SMAX, UMAX
	0b01101: {vec: szNoD, scal: szNone}, // SMIN, UMIN
	0b01110: {vec: szNoD, scal: szNone}, // SABD, UABD
	0b01111: {vec: szNoD, scal: szNone}, // SABA, UABA
	0b10000: {vec: szAll, scal: szD},    // ADD, SUB
	0b10001: {vec: szAll, scal: szD},    // CMTST, CMEQ
	0b10010: {vec: szNoD, scal: szNone}, // MLA, MLS
	0b10011: {vec: szNoD, scal: szNone}, // MUL (U=0), PMUL (U=1: 8 bits only)
	0b10100: {vec: szNoD, pair: true},   // SMAXP, UMAXP
	0b10101: {vec: szNoD, pair: true},   // SMINP, UMINP
	0b10110: {vec: szHS, scal: szHS},    // SQDMULH, SQRDMULH
	0b10111: {vec: szAll, pair: true},   // ADDP (U=0)
}

// The floating-point three-same kinds by U, a (size<1>) and opcode
// 11000..11111.
var tsFPKinds = map[uint32]tsKind{
	0<<6 | 0<<5 | 0b11000: {vec: szAll},              // FMAXNM
	0<<6 | 0<<5 | 0b11001: {vec: szAll},              // FMLA
	0<<6 | 0<<5 | 0b11010: {vec: szAll},              // FADD
	0<<6 | 0<<5 | 0b11011: {vec: szAll, scal: szAll}, // FMULX
	0<<6 | 0<<5 | 0b11100: {vec: szAll, scal: szAll}, // FCMEQ
	0<<6 | 0<<5 | 0b11110: {vec: szAll},              // FMAX
	0<<6 | 0<<5 | 0b11111: {vec: szAll, scal: szAll}, // FRECPS
	0<<6 | 1<<5 | 0b11000: {vec: szAll},              // FMINNM
	0<<6 | 1<<5 | 0b11001: {vec: szAll},              // FMLS
	0<<6 | 1<<5 | 0b11010: {vec: szAll},              // FSUB
	0<<6 | 1<<5 | 0b11110: {vec: szAll},              // FMIN
	0<<6 | 1<<5 | 0b11111: {vec: szAll, scal: szAll}, // FRSQRTS
	1<<6 | 0<<5 | 0b11000: {vec: szAll, pair: true},  // FMAXNMP
	1<<6 | 0<<5 | 0b11010: {vec: szAll, pair: true},  // FADDP
	1<<6 | 0<<5 | 0b11011: {vec: szAll},              // FMUL
	1<<6 | 0<<5 | 0b11100: {vec: szAll, scal: szAll}, // FCMGE
	1<<6 | 0<<5 | 0b11101: {vec: szAll, scal: szAll}, // FACGE
	1<<6 | 0<<5 | 0b11110: {vec: szAll, pair: true},  // FMAXP
	1<<6 | 0<<5 | 0b11111: {vec: szAll},              // FDIV
	1<<6 | 1<<5 | 0b11000: {vec: szAll, pair: true},  // FMINNMP
	1<<6 | 1<<5 | 0b11010: {vec: szAll, scal: szAll}, // FABD
	1<<6 | 1<<5 | 0b11100: {vec: szAll, scal: szAll}, // FCMGT
	1<<6 | 1<<5 | 0b11101: {vec: szAll, scal: szAll}, // FACGT
	1<<6 | 1<<5 | 0b11110: {vec: szAll, pair: true},  // FMINP
}

// The integer two-register-misc operations that exist for every size:
// opcode<16:12>, U (U=1 absent when the entry is missing).
var miscSized = map[uint32][2]bool{
	0b00011: {true, true},  // SUQADD, USQADD
	0b00111: {true, true},  // SQABS, SQNEG
	0b01000: {true, true},  // CMGT (zero), CMGE (zero)
	0b01001: {true, true},  // CMEQ (zero), CMLE (zero)
	0b01010: {true, false}, // CMLT (zero)
	0b01011: {true, true},  // ABS, NEG
}

// Which forms a floating-point two-register-misc operation exists in.
const (
	fmNone byte = iota
	fmVector
	fmBoth // vector and scalar
)

// The floating-point two-register-misc operations by U, a (size<1>) and
// opcode<16:12>. FRECPX (scalar only) is not here.
var miscFPKinds = map[uint32]byte{
	0<<6 | 1<<5 | 0b01100: fmBoth,   // FCMGT (zero)
	0<<6 | 1<<5 | 0b01101: fmBoth,   // FCMEQ (zero)
	0<<6 | 1<<5 | 0b01110: fmBoth,   // FCMLT (zero)
	0<<6 | 1<<5 | 0b01111: fmVector, // FABS
	0<<6 | 1<<5 | 0b11000: fmVector, // FRINTP
	0<<6 | 1<<5 | 0b11001: fmVector, // FRINTZ
	0<<6 | 1<<5 | 0b11010: fmBoth,   // FCVTPS
	0<<6 | 1<<5 | 0b11011: fmBoth,   // FCVTZS
	0<<6 | 1<<5 | 0b11101: fmBoth,   // FRECPE
	0<<6 | 1<<5 | 0b11111: fmVector, // FRECPX is scalar only: see twoRegMiscFP
	0<<6 | 0<<5 | 0b11000: fmVector, // FRINTN
	0<<6 | 0<<5 | 0b11001: fmVector, // FRINTM
	0<<6 | 0<<5 | 0b11010: fmBoth,   // FCVTNS
	0<<6 | 0<<5 | 0b11011: fmBoth,   // FCVTMS
	0<<6 | 0<<5 | 0b11100: fmBoth,   // FCVTAS
	0<<6 | 0<<5 | 0b11101: fmBoth,   // SCVTF
	1<<6 | 1<<5 | 0b01100: fmBoth,   // FCMGE (zero)
	1<<6 | 1<<5 | 0b01101: fmBoth,   // FCMLE (zero)
	1<<6 | 1<<5 | 0b01111: fmVector, // FNEG
	1<<6 | 1<<5 | 0b11001: fmVector, // FRINTI
	1<<6 | 1<<5 | 0b11010: fmBoth,   // FCVTPU
	1<<6 | 1<<5 | 0b11011: fmBoth,   // FCVTZU
	1<<6 | 1<<5 | 0b11101: fmBoth,   // FRSQRTE
	1<<6 | 1<<5 | 0b11111: fmVector, // FSQRT
	1<<6 | 0<<5 | 0b11000: fmVector, // FRINTA
	1<<6 | 0<<5 | 0b11001: fmVector, // FRINTX
	1<<6 | 0<<5 | 0b11010: fmBoth,   // FCVTNU
	1<<6 | 0<<5 | 0b11011: fmBoth,   // FCVTMU
	1<<6 | 0<<5 | 0b11100: fmBoth,   // FCVTAU
	1<<6 | 0<<5 | 0b11101: fmBoth,   // UCVTF
}

// decodeSIMDArith is the AdvSIMD scalar (01x1; bit 28 set) and vector
// (0xx0) arithmetic: three same, three different, two-register misc,
// across lanes and pairwise, shift by immediate and by element.
func decodeSIMDArith(i *insn, sc bool) {
	w := i.word
	// The AdvSIMD class masks are kwemu's (simd_arith.zig exec): the Q
	// bit (30) and U (29) are not in them; the classes are exclusive.
	if sc {
		switch {
		case w&0xdf200400 == 0x5e200400: // three same
			decodeSIMDThreeSame(i, true)
		case w&0xdf3e0c00 == 0x5e300800: // across lanes, scalar pairwise
			decodeSIMDAcross(i, true)
		case w&0xdf3e0c00 == 0x5e200800: // scalar two-register misc
			decodeSIMDTwoRegMisc(i, true)
		case w&0xdf200c00 == 0x5e200000: // three different
			decodeSIMDThreeDiff(i, true)
		case w&0xdf800400 == 0x5f000400: // shift by immediate
			decodeSIMDShiftImm(i, true)
		case w&0xdf000400 == 0x5f000000: // by element
			decodeSIMDIndexed(i, true)
		}
		return
	}
	switch {
	case w&0x9f200400 == 0x0e200400: // three same
		decodeSIMDThreeSame(i, false)
	case w&0x9f3e0c00 == 0x0e300800: // across lanes
		decodeSIMDAcross(i, false)
	case w&0x9f3e0c00 == 0x0e200800: // two-register misc
		decodeSIMDTwoRegMisc(i, false)
	case w&0x9f200c00 == 0x0e200000: // three different
		decodeSIMDThreeDiff(i, false)
	case w&0x9f800400 == 0x0f000400: // shift by immediate (immh != 0)
		decodeSIMDShiftImm(i, false)
	case w&0x9f000400 == 0x0f000000: // by element
		decodeSIMDIndexed(i, false)
	case w&0x9f208400 == 0x0e008400: // three same extra: SDOT, UDOT
		decodeSIMDThreeSameExtra(i)
	}
}

// decodeSIMDThreeSame is the AdvSIMD three same (0 Q U 01110 size 1 Rm
// opcode 1 Rn Rd, and the scalar 01 U 11110 ...): opcode 11000..11111 is
// floating point, the integer kinds are tsKinds.
func decodeSIMDThreeSame(i *insn, sc bool) {
	w := i.word
	q := bits(w, 30, 30)
	u := bits(w, 29, 29)
	size := bits(w, 23, 22)
	opcode := bits(w, 15, 11)
	var kind tsKind
	if opcode >= 0b11000 {
		k, ok := tsFPKinds[u<<6|bits(w, 23, 23)<<5|opcode]
		if !ok {
			return
		}
		kind, i.env = k, true
	} else {
		k, ok := tsKinds[opcode]
		if !ok {
			return
		}
		kind = k
		// SQADD, UQADD, SQSUB, UQSUB, SQSHL, UQSHL, SQRSHL, UQRSHL,
		// SQDMULH, SQRDMULH saturate: QC
		switch opcode {
		case 0b00001, 0b00101, 0b01001, 0b01011, 0b10110:
			i.env = true
		case 0b00000, 0b00010, 0b00100, 0b01000, 0b01010, 0b01100, 0b01101, 0b01110, 0b01111,
			0b10000, 0b10001, 0b10010, 0b10011, 0b10100, 0b10101, 0b10111:
			i.env = false
		}
		if opcode == 0b10011 && u == 1 { // PMUL: 8-bit lanes only
			kind.vec = szB
		}
		if opcode == 0b10111 && u == 1 { // no UMAXP
			return
		}
	}
	allowed := kind.vec
	if sc {
		allowed = kind.scal
	}
	if allowed>>size&1 == 0 {
		return
	}
	if !sc && q == 0 {
		if opcode >= 0b11000 {
			// floating point: kwemu's sz is bit 22 alone (2D needs Q=1)
			if size&1 != 0 {
				return
			}
		} else if size == 3 {
			return
		}
	}
	i.copy()
}

// decodeSIMDThreeSameExtra is SDOT, UDOT (three same extra: 0 Q U 01110
// size 0 Rm 1 opcode 1 Rn Rd; opcode 0010, size 10, FEAT_DotProd). Every
// other form is kwemu's.
func decodeSIMDThreeSameExtra(i *insn) {
	w := i.word
	if bits(w, 14, 11) != 0b0010 || bits(w, 23, 22) != 2 || isa&featDotProd == 0 {
		return
	}
	i.copy()
}

// decodeSIMDAcross is the across-lanes instructions (0 Q U 01110 size 11000
// opcode 10 Rn Rd) and, in scalar form (01 U 11110 ...), the scalar
// pairwise ones (ADDP; FMAXNMP, FMINNMP, FADDP, FMAXP, FMINP).
func decodeSIMDAcross(i *insn, sc bool) {
	w := i.word
	q := bits(w, 30, 30)
	u := bits(w, 29, 29)
	size := bits(w, 23, 22)
	opcode := bits(w, 16, 12)
	if sc {
		switch opcode {
		case 0b11011: // ADDP (scalar)
			if u == 0 && size == 3 {
				i.copy()
				i.zeroUpper = true
			}
		case 0b01100: // FMAXNMP (scalar), FMINNMP (scalar)
			if u == 1 {
				i.copy()
				i.env = true
			}
		case 0b01101: // FADDP (scalar): 2S (bit22=0 → 2S) and 2D (bit22=1); a = bit23 must be 0
			if u == 1 && bits(w, 23, 23) == 0 {
				i.copy()
				i.env = true
			}
		case 0b01111: // FMAXP (scalar), FMINP (scalar)
			if u == 1 {
				i.copy()
				i.env = true
			}
		}
		return
	}
	fp := false
	switch opcode {
	case 0b00011, 0b01010, 0b11010: // SADDLV/UADDLV, SMAXV/UMAXV, SMINV/UMINV
	case 0b11011: // ADDV (U=0 only)
		if u == 1 {
			return
		}
	case 0b01100, 0b01111: // FMAXNMV/FMINNMV, FMAXV/FMINV: 4S only in ARMv8.0 (U=1, Q=1, bit22=0: a = bit23 picks max/min)
		if u != 1 || q != 1 || size&1 != 0 {
			return
		}
		fp = true
	default:
		return
	}
	if size == 3 || (size == 2 && q == 0) {
		return
	}
	i.copy()
	i.env = fp
}

// decodeSIMDTwoRegMisc is the two-register miscellaneous instructions:
// vector (0 Q U 01110 size 10000 opcode 10 Rn Rd) and scalar (01 U 11110
// size 10000 opcode 10 Rn Rd), integer and floating point.
func decodeSIMDTwoRegMisc(i *insn, sc bool) {
	w := i.word
	q := bits(w, 30, 30)
	u := bits(w, 29, 29)
	size := bits(w, 23, 22)
	opcode := bits(w, 16, 12)
	if exists, ok := miscSized[opcode]; ok && exists[u] {
		if sc {
			// SUQADD, USQADD, SQABS, SQNEG: B, H, S, D; the comparisons,
			// ABS and NEG: D only
			if opcode != 0b00011 && opcode != 0b00111 && size != 3 {
				return
			}
		} else if size == 3 && q == 0 {
			return
		}
		i.copy()
		// SUQADD (00011 U=0), SQABS/SQNEG (00111) saturate: QC; USQADD and the rest do not
		i.env = (opcode == 0b00011 && u == 0) || opcode == 0b00111
		return
	}
	switch opcode {
	case 0b00000, 0b00001: // REV64, REV32 (U=1), REV16
		if sc || opcode == 1 && u == 1 {
			return
		}
		cont := uint32(3) // log2 of the container bytes
		if opcode == 1 {
			cont = 1
		} else if u == 1 {
			cont = 2
		}
		if size >= cont {
			return
		}
		i.copy()
	case 0b00010, 0b00110: // [SU]ADDLP, [SU]ADALP
		if sc || size == 3 {
			return
		}
		i.copy()
	case 0b00100: // CLS, CLZ
		if sc || size == 3 {
			return
		}
		i.copy()
	case 0b00101: // CNT (U=0), NOT, RBIT (U=1)
		if sc || !((u == 0 && size == 0) || (u == 1 && (size == 0 || size == 1))) {
			return
		}
		i.copy()
	case 0b10010, 0b10100: // XTN/SQXTUN (U=1), SQXTN/UQXTN (U=1)
		if size == 3 || sc && opcode == 0b10010 && u == 0 {
			return
		}
		i.copy()
		// SQXTN (10100 U=0), SQXTUN (10010 U=1), UQXTN (10100 U=1) saturate: QC; XTN does not
		i.env = opcode == 0b10100 || u == 1
	case 0b10011: // SHLL, SHLL2
		if sc || u == 0 || size == 3 {
			return
		}
		i.copy()
	case 0b11100:
		if sc || size < 2 { // scalar: FCVTAS, FCVTAU (floating point); vector size 00: the same
			decodeSIMDTwoRegMiscFP(i, sc)
			return
		}
		if size == 3 { // reserved
			return
		}
		i.copy() // URECPE, URSQRTE: size 1x, vector only
	case 0b01100, 0b01101, 0b01110, 0b01111, 0b10110, 0b10111, 0b11000, 0b11001,
		0b11010, 0b11011, 0b11101, 0b11110, 0b11111:
		decodeSIMDTwoRegMiscFP(i, sc)
	}
}

// decodeSIMDTwoRegMiscFP is the floating-point part of the two-register
// miscellaneous instructions: FCVTN, FCVTXN, FCVTL, the conditional
// compares, rounding, conversions, estimates and square root.
func decodeSIMDTwoRegMiscFP(i *insn, sc bool) {
	w := i.word
	q := bits(w, 30, 30)
	u := bits(w, 29, 29)
	a := bits(w, 23, 23)
	sz := bits(w, 22, 22)
	opcode := bits(w, 16, 12)
	if a == 0 && (opcode == 0b10110 || opcode == 0b10111) {
		if sc {
			// FCVTXN (scalar): U=1, size=1
			if opcode == 0b10110 && u == 1 && sz == 1 {
				i.copy()
				i.env = true
			}
			return
		}
		if opcode == 0b10111 && u == 1 { // FCVTL is U=0
			return
		}
		if opcode == 0b10110 && u == 1 && sz == 0 { // FCVTXN needs size 1
			return
		}
		i.copy()
		i.env = true
		return
	}
	k := u<<6 | a<<5 | opcode
	if k == 0<<6|1<<5|0b11111 { // FRECPX: scalar only (the vector encoding is unallocated)
		if sc {
			i.copy()
			i.env = true
		}
		return
	}
	where, ok := miscFPKinds[k]
	if !ok {
		return
	}
	if sc {
		if where != fmBoth {
			return
		}
	} else if sz == 1 && q == 0 {
		return
	}
	i.copy()
	i.env = true
}

// decodeSIMDThreeDiff is the AdvSIMD three different (0 Q U 01110 size 1 Rm
// opcode 00 Rn Rd; scalar 01 U 11110 ...: SQDMLAL, SQDMLSL, SQDMULL only).
func decodeSIMDThreeDiff(i *insn, sc bool) {
	w := i.word
	u := bits(w, 29, 29)
	size := bits(w, 23, 22)
	opcode := bits(w, 15, 12)
	switch opcode {
	case 0b0100, 0b0110: // ADDHN, SUBHN (U=0); RADDHN, RSUBHN (U=1)
		if sc || size == 3 {
			return
		}
		i.copy()
		return
	case 0b1001, 0b1011, 0b1101: // SQDMLAL, SQDMLSL, SQDMULL (U=0)
		if u == 1 || size == 0 || size == 3 {
			return
		}
		i.copy()
		i.env = true
		return
	case 0b1110: // PMULL: 8-bit lanes; the 64-bit form needs the PMULL feature (off), and it is vector only
		if sc || u == 1 || size != 0 {
			return
		}
		i.copy()
		return
	case 0b1111:
		return
	}
	if sc || size == 3 {
		return
	}
	i.copy()
}

// decodeSIMDShiftImm is the AdvSIMD shift by immediate (0 Q U 011110 immh
// immb opcode 1 Rn Rd, scalar 01 U 111110 ...; immh != 0).
func decodeSIMDShiftImm(i *insn, sc bool) {
	w := i.word
	q := bits(w, 30, 30)
	u := bits(w, 29, 29)
	immh := bits(w, 22, 19)
	opcode := bits(w, 15, 11)
	if immh == 0 {
		return
	}
	if opcode == 0b11100 || opcode == 0b11111 { // fixed-point conversions (floating point)
		decodeSIMDShiftImmFP(i, sc)
		return
	}
	// The element size is the position of immh's highest set bit.
	size := uint32(3)
	for immh>>size&1 == 0 {
		size--
	}
	// Same-element-size operations: opcode<15:11>, U.
	switch opcode {
	case 0b00000, 0b00010, 0b00100, 0b00110: // [SU]SHR, [SU]SRA, [SU]RSHR, [SU]RSRA
	case 0b01000: // SRI (U=1)
		if u == 0 {
			return
		}
	case 0b01010: // SHL (U=0), SLI (U=1)
	case 0b01100: // SQSHLU (U=1)
		if u == 0 {
			return
		}
		i.env = true
	case 0b01110: // SQSHL (U=0), UQSHL (U=1)
		i.env = true
	default:
		goto other
	}
	if sc {
		// the saturating left shifts exist for B, H, S, D; the rest D only
		if opcode < 0b01100 && size != 3 {
			return
		}
	} else if size == 3 && q == 0 {
		return
	}
	i.copy()
	return
other:
	switch opcode {
	case 0b10000, 0b10001, 0b10010, 0b10011: // SHRN, RSHRN, SQSHRUN, SQRSHRUN, [SU]QSHRN, [SU]QRSHRN
		if size == 3 || sc && opcode>>1 == 0b1000 && u == 0 { // no scalar [R]SHRN
			return
		}
		i.copy()
		// [R]SHRN (opcode>>1 == 0b1000, U=0) do not saturate: the rest may set QC
		i.env = opcode == 0b10010 || opcode == 0b10011 || opcode == 0b10100 || opcode == 0b10101
	case 0b10100: // SSHLL, USHLL
		if sc || size == 3 {
			return
		}
		i.copy()
	}
}

// decodeSIMDShiftImmFP is SCVTF, UCVTF, FCVTZS, FCVTZU (fixed point) in
// the shift-by-immediate space: immh 1xxx is double (fbits = 128 - immh:immb),
// 01xx single (64 - immh:immb); 001x is FEAT_FP16.
func decodeSIMDShiftImmFP(i *insn, sc bool) {
	w := i.word
	q := bits(w, 30, 30)
	immh := bits(w, 22, 19)
	dbl := immh&0b1000 != 0
	if !dbl && immh&0b0100 == 0 {
		return
	}
	if dbl && !sc && q == 0 {
		return
	}
	i.copy()
	i.env = true
}

// decodeSIMDIndexed is the AdvSIMD by-element instructions (0 Q U 01111
// size L M Rm opcode H 0 Rn Rd; scalar 01 U 11111 ...): MUL, MLA, MLS,
// [SU]MULL, [SU]MLAL, [SU]MLSL, SQDMULH, SQRDMULH, SQDMULL, SQDMLAL,
// SQDMLSL, SDOT, UDOT, and FMLA, FMLS, FMUL, FMULX.
func decodeSIMDIndexed(i *insn, sc bool) {
	w := i.word
	u := bits(w, 29, 29)
	size := bits(w, 23, 22)
	opcode := bits(w, 15, 12)
	switch opcode {
	case 0b0001, 0b0101, 0b1001: // FMLA, FMLS (U=0), FMUL, FMULX (U=0/1): size 1x
		if (opcode == 0b0001 || opcode == 0b0101) && u == 1 {
			return // FCMLA (FEAT_FCMA)
		}
		decodeSIMDIndexedFP(i, sc)
		return
	case 0b1110: // SDOT, UDOT by element: size 10, FEAT_DotProd, vector only
		if !sc && size == 2 && isa&featDotProd != 0 {
			i.copy()
		}
		return
	}
	sat := false
	switch opcode {
	case 0b0000: // MLA: U=1, vector only
		if u == 0 || sc {
			return
		}
	case 0b0100: // MLS: U=1, vector only
		if u == 0 || sc {
			return
		}
	case 0b1000: // MUL: U=0, vector only
		if u == 1 || sc {
			return
		}
	case 0b0010, 0b0110, 0b1010: // [SU]MLAL, [SU]MLSL, [SU]MULL: vector only
		if sc {
			return
		}
	case 0b0011, 0b0111, 0b1011, 0b1100, 0b1101: // SQDMLAL, SQDMLSL, SQDMULL, SQDMULH, SQRDMULH: U=0
		if u == 1 {
			return
		}
		sat = true
	default:
		return // SQRDMLSH, SUDOT/USDOT, FMLAL (later versions)
	}
	if size != 1 && size != 2 {
		return
	}
	i.copy()
	i.env = sat
}

// decodeSIMDIndexedFP is FMLA, FMLS, FMUL, FMULX (by element): size 1x
// only; single precision (size 01): index H:L, Vm = M:Rm; double (size
// 10): index H (L must be 0), Vm = M:Rm, and vector Q = 1 only.
func decodeSIMDIndexedFP(i *insn, sc bool) {
	w := i.word
	q := bits(w, 30, 30)
	// kwemu (simd_fp.zig indexed): bit 23 must be set (size 1x: FP16 is
	// size 00), the double form is bit 22 alone; a double with L = 1, or
	// vector with Q = 0, is unallocated.
	if bits(w, 23, 23) == 0 {
		return
	}
	if bits(w, 22, 22) == 1 && (bits(w, 21, 21) == 1 || (!sc && q == 0)) {
		return
	}
	i.copy()
	i.env = true
}

// decodeSIMDStruct decodes the AdvSIMD structure loads and stores
// (opLoadStore with vstruct): the multiple-structure LD1..LD4 / ST1..ST4
// (0 Q 0011 0 0 P L 0 Rm opcode size Rn Rt) and the single-structure
// ones, including LD1R..LD4R (0 Q 0011 0 1 P L R Rm opcode S size Rn Rt).
// The access is vtotal bytes at Xn (at most 64, as in kwemu) and, for
// post-index (P = 1), Xn is then incremented by vtotal (Rm = 31) or by Xm.
func decodeSIMDStruct(i *insn) {
	w := i.word
	post := bits(w, 23, 23) == 1
	l := bits(w, 22, 22) == 1
	q := bits(w, 30, 30) == 1
	total := int64(8)
	if q {
		total = 16
	}
	if bits(w, 24, 24) == 0 {
		// multiple structures: LD1..LD4 / ST1..ST4
		if post {
			if bits(w, 21, 21) != 0 {
				return
			}
		} else if bits(w, 21, 16) != 0 {
			return
		}
		size := bits(w, 11, 10)
		var nregs, inter uint8
		switch bits(w, 15, 12) {
		case 0b0000: // LD4/ST4
			nregs, inter = 4, 1
		case 0b0010: // 4 registers, LD1/ST1
			nregs, inter = 4, 0
		case 0b0100: // LD3/ST3
			nregs, inter = 3, 1
		case 0b0110: // 3 registers, LD1/ST1
			nregs, inter = 3, 0
		case 0b0111: // 1 register, LD1/ST1
			nregs, inter = 1, 0
		case 0b1000: // LD2/ST2
			nregs, inter = 2, 1
		case 0b1010: // 2 registers, LD1/ST1
			nregs, inter = 2, 0
		default:
			return
		}
		// LD2-4 / ST2-4 .1d: unallocated (interleaved, 64-bit elements, Q=0)
		if size == 3 && !q && inter == 1 {
			return
		}
		total *= int64(nregs)
		i.vregs, i.vinter, i.velem = nregs, inter, uint8(size)
		i.vmulti = true
	} else {
		// single structure: LD1..LD4 / ST1..ST4 one lane, LD1R..LD4R
		if !post && bits(w, 20, 16) != 0 {
			return
		}
		opcode := bits(w, 15, 13)
		sbit := bits(w, 12, 12)
		size := bits(w, 11, 10)
		nregs := uint8(((opcode&1)<<1 | bits(w, 21, 21)) + 1)
		var scale, lane uint32
		rep := false
		switch opcode >> 1 {
		case 0: // 8-bit
			scale, lane = 0, (bits(w, 30, 30)<<3)|(sbit<<2)|size
		case 1: // 16-bit: size x0
			if size&1 != 0 {
				return
			}
			scale, lane = 1, (bits(w, 30, 30)<<2)|(sbit<<1)|(size>>1)
		case 2: // 32-bit (size 00), 64-bit (size 01, S=0)
			if size == 0 {
				scale, lane = 2, (bits(w, 30, 30)<<1)|sbit
			} else {
				if size != 1 || sbit != 0 {
					return
				}
				scale, lane = 3, bits(w, 30, 30)
			}
		case 3: // LD1R..LD4R: no S, any size
			if !l || sbit != 0 {
				return
			}
			scale, rep = size, true
		}
		total = (int64(1) << scale) * int64(nregs)
		i.vregs, i.vinter, i.velem, i.vlane, i.vrep = nregs, 0, uint8(scale), uint8(lane), rep
	}
	i.vstruct = true
	i.vq = q
	i.op = opLoadStore
	i.load = l
	i.simd = true
	i.mode = modeOffset
	if post {
		i.mode = modePost
		i.rm = bits(w, 20, 16)
		if i.rm == 31 {
			i.imm = total
		} else {
			i.vpostReg = true
		}
	}
	i.vtotal = total
	i.rn = bits(w, 9, 5)
	i.rt = bits(w, 4, 0)
}

// SIMDMaskValue reports the mask SetSIMDMask set.
func SIMDMaskValue() uint32 { return simdMask }
