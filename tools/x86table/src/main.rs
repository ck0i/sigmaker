//! Prints `x86_table.blood`: what iced-x86 1.22 does with every opcode, as compact tables.
//!
//! Each opcode is decoded in every prefix context and ModRM shape, and then again with one register number,
//! mask or address size changed at a time to see which of them make it invalid. `x86.blood` explains the
//! encoding of the result.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::HashMap;
use std::fmt::Write;

const LEGACY: usize = 0;
const VEX: usize = 1; // and XOP is 2
const EVEX: usize = 3;
/// Opcode maps per space.
const MAPS: [usize; 4] = [4, 4, 3, 8];

/// Declares the rule bits of a leaf, here and in the printed table.
macro_rules! rules {
    ($($name:ident = $bit:literal, $doc:literal;)*) => {
        $(const $name: u64 = 1 << $bit;)*
        const RULES: &[(&str, u64, &str)] = &[$((stringify!($name), $name, $doc)),*];
    };
}

rules! {
    LOCK = 0, "A `lock` prefix is allowed.";
    XLAT = 1, "Implied memory with a base and an index.";
    NO_MEM = 2, "ModRM never brings a memory operand, whatever its mod.";
    VSIB = 3, "The index is a vector register.";
    R_CLEAR = 4, "REX.R or its VEX and EVEX counterparts must be clear.";
    R2_CLEAR = 5, "EVEX.R' must name one of the first 16 registers.";
    B_CLEAR = 6, "REX.B or its VEX counterpart must be clear, for a register operand.";
    V_CLEAR = 7, "vvvv must name no register.";
    V_LOW = 8, "vvvv must name one of the first 8 registers.";
    K_NONE = 9, "There can be no opmask.";
    K_SOME = 10, "There must be an opmask.";
    REG_NOT_V = 11, "ModRM.reg and vvvv must differ.";
    REG_NOT_RM = 12, "ModRM.reg must differ from the rm register or the vector index.";
    V_NOT_RM = 13, "vvvv must differ from the rm register or the vector index.";
    SIB = 14, "Memory needs a SIB byte.";
    MPX = 15, "Addresses are 64-bit in 64-bit code whatever the prefixes, and can't be 16-bit.";
    NO_RIP = 16, "Memory can't be relative to RIP.";
    ADDR32 = 17, "The address size must be 32 bits.";
}

#[derive(Clone, Copy, Debug)]
struct Row {
    long: bool,
    space: usize,
    map: usize,
    /// Mandatory prefix: none, 66, F3, F2.
    pp: usize,
}

/// What precedes the opcode, besides the row. `ctx` is W | L<<1 | b<<3 | z<<4; for legacy opcodes the low bit
/// of L says whether there is a 66 prefix.
#[derive(Clone, Copy, Default)]
struct Config {
    ctx: u32,
    r: bool,
    b: bool,
    r2: bool,
    vvvv: u8,
    aaa: u8,
    index: u8,
    addr: bool,
    lock: bool,
}

struct Seen {
    insn: Instruction,
    valid: bool,
    /// Bytes read after the opcode.
    used: usize,
    disp: usize,
    imm: (usize, usize),
}

/// How an instruction ends: its immediate, branch offset or absolute address. The order is the encoding.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Tail {
    None,
    Ib,
    /// A register number in an immediate byte.
    Is4,
    Iw,
    /// 2 or 4 bytes, sign-extended with W.
    Iz,
    /// 2 or 4 bytes, always sign-extended.
    IzSigned,
    /// 2, 4 or 8 bytes.
    Iv,
    Id,
    IwIb,
    IbIb,
    Jb,
    Jz,
    /// `xbegin`, which has a 16-bit form in 64-bit code too.
    Jx,
    Far,
    /// An absolute address as wide as the address size.
    Moffs,
    /// The 3DNow! opcode.
    Suffix,
}

const TAILS: [Tail; 16] = [
    Tail::None,
    Tail::Ib,
    Tail::Is4,
    Tail::Iw,
    Tail::Iz,
    Tail::IzSigned,
    Tail::Iv,
    Tail::Id,
    Tail::IwIb,
    Tail::IbIb,
    Tail::Jb,
    Tail::Jz,
    Tail::Jx,
    Tail::Far,
    Tail::Moffs,
    Tail::Suffix,
];

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Leaf {
    /// Contexts in which the opcode is valid, and those in which iced reads nothing after ModRM.
    valid: u32,
    stop: u32,
    tail: Tail,
    flow: u32,
    name: u32,
    rules: u64,
    /// log2 of the EVEX disp8 scale, a nibble for each W, L, b.
    scale: u64,
}

fn contexts(row: Row) -> impl Iterator<Item = u32> {
    (0..32u32).filter(move |&c| match row.space {
        LEGACY => c < 4 && (row.long || c & 1 == 0) && (row.pp > 1 || row.pp as u32 == c >> 1),
        EVEX => true,
        _ => c < 4,
    })
}

/// Decodes the opcode followed by `modrm`, a SIB byte if that wants one, `next` and zeroes.
fn probe(row: Row, op: u8, modrm: u8, next: u8, c: Config) -> Seen {
    let bit = |set: bool, n: u32| (set as u8) << n;
    let (w, l) = (c.ctx & 1 != 0, (c.ctx >> 1 & 3) as u8);
    let mut code = [0u8; 32];
    let mut len = 0;
    let mut put = |bytes: &[u8]| {
        code[len..len + bytes.len()].copy_from_slice(bytes);
        len += bytes.len();
        len
    };
    put(&[0x67][..c.addr as usize]);
    put(&[0xF0][..c.lock as usize]);
    let not_rxb = !(bit(c.r, 7) | bit(c.b, 5)) & 0xE0;
    let p1 = bit(w, 7) | (!c.vvvv & 15) << 3 | row.pp as u8;
    match row.space {
        LEGACY => {
            put(&[0x66][..(l & 1) as usize]);
            put([&[][..], &[], &[0xF3], &[0xF2]][row.pp]);
            let rex = 0x40 | bit(w, 3) | bit(c.r, 2) | bit(c.b, 0);
            put(&[rex][..(rex != 0x40) as usize]);
            put([&[][..], &[0x0F], &[0x0F, 0x38], &[0x0F, 0x3A]][row.map]);
        }
        EVEX => {
            let p2 = bit(c.ctx & 16 != 0, 7) | l << 5 | bit(c.ctx & 8 != 0, 4) | bit(c.vvvv < 16, 3) | c.aaa;
            put(&[0x62, not_rxb | bit(!c.r2, 4) | row.map as u8, p1 | 4, p2]);
        }
        VEX => _ = put(&[0xC4, not_rxb | row.map as u8, p1 | l << 2]),
        _ => _ = put(&[0x8F, not_rxb | (row.map as u8 + 8), p1 | l << 2]),
    }
    let base = put(&[op]);
    put(&[modrm]);
    if modrm >> 6 != 3 && modrm & 7 == 4 {
        put(&[c.index << 3]);
    }
    put(&[next]);
    let mut decoder = Decoder::with_ip(if row.long { 64 } else { 32 }, &code, 0, DecoderOptions::NONE);
    let insn = decoder.decode();
    let at = decoder.get_constant_offsets(&insn);
    Seen {
        insn,
        valid: !insn.is_invalid(),
        used: decoder.position() - base,
        disp: at.displacement_size(),
        imm: (at.immediate_size(), at.immediate_size2()),
    }
}

/// The first valid way to encode this opcode and ModRM byte in `ctx`, or else an invalid one. Between them the
/// candidates satisfy every rule there is.
fn settle(row: Row, op: u8, modrm: u8, ctx: u32) -> (Config, Seen) {
    let mut first = None;
    for i in 0..24 {
        let c = Config {
            ctx,
            aaa: i & 1,
            index: 1 + (i >> 1 & 1),
            addr: i >> 2 & 1 != 0,
            vvvv: [0, 5, 6][(i >> 3) as usize],
            ..Config::default()
        };
        let seen = probe(row, op, modrm, 0, c);
        if seen.valid {
            return (c, seen);
        }
        first.get_or_insert((c, seen));
    }
    first.unwrap()
}

/// Bytes a tail takes, the sizes iced reports for them, and the kind of the operand that holds them.
fn expect(tail: Tail, long: bool, ctx: u32, addr: bool) -> (usize, (usize, usize), Option<OpKind>) {
    use OpKind::*;
    let wide = ctx & 1 != 0;
    let short = !wide && ctx & 2 != 0;
    let z = if short { 2 } else { 4 };
    let near = |short| {
        Some(if long {
            NearBranch64
        } else if short {
            NearBranch16
        } else {
            NearBranch32
        })
    };
    let zkind = if short { None } else { Some(if wide { Immediate32to64 } else { Immediate32 }) };
    match tail {
        Tail::None | Tail::Suffix => (0, (0, 0), None),
        Tail::Ib => (1, (1, 0), None),
        Tail::Is4 => (1, (0, 0), None),
        Tail::Iw => (2, (2, 0), None),
        Tail::Iz => (z, (z, 0), zkind),
        Tail::IzSigned => (z, (z, 0), zkind.map(|_| Immediate32to64)),
        Tail::Iv if wide => (8, (8, 0), Some(Immediate64)),
        Tail::Iv => (z, (z, 0), zkind),
        Tail::Id => (4, (4, 0), Some(Immediate32)),
        Tail::IwIb => (3, (2, 1), None),
        Tail::IbIb => (2, (1, 1), None),
        Tail::Jb => (1, (1, 0), near(short)),
        Tail::Jz if long => (4, (4, 0), near(false)),
        Tail::Jz => (z, (z, 0), near(short)),
        Tail::Jx => (z, (z, 0), near(false)),
        Tail::Far => (z + 2, (z, 2), Some(if short { FarBranch16 } else { FarBranch32 })),
        Tail::Moffs => (if long { 8 } else { 4 } >> addr as u32, (0, 0), None),
    }
}

/// The kind of the operand `x86.blood` reports a value, a branch target or a far pointer for.
fn telling_kind(insn: &Instruction) -> Option<OpKind> {
    use OpKind::*;
    insn.op_kinds().find(|k| {
        matches!(k, Immediate32 | Immediate32to64 | Immediate64 | NearBranch16 | NearBranch32 | NearBranch64)
            || matches!(k, FarBranch16 | FarBranch32)
    })
}

fn flow_index(insn: &Instruction) -> u32 {
    match insn.flow_control() {
        FlowControl::Next => 0,
        FlowControl::UnconditionalBranch => 1,
        FlowControl::IndirectBranch => 2,
        FlowControl::ConditionalBranch => 3,
        FlowControl::Return => 4,
        FlowControl::Call => 5,
        FlowControl::IndirectCall => 6,
        FlowControl::Interrupt => 7,
        FlowControl::Exception => 8,
        _ => 9,
    }
}

fn name_index(insn: &Instruction) -> u32 {
    match insn.mnemonic() {
        Mnemonic::Lea => 0,
        Mnemonic::Int3 => 1,
        Mnemonic::Ud2 => 2,
        _ => 3,
    }
}

/// Describes one opcode with one ModRM byte, or one that has none.
fn leaf(row: Row, op: u8, modrm: Option<u8>) -> Leaf {
    let byte = modrm.unwrap_or(0xC0);
    let mem = modrm.is_some() && byte >> 6 != 3;
    let reg = byte >> 3 & 7;
    let what = format!("{row:?} {op:02X} {byte:02X}");
    let seen: Vec<_> = contexts(row).map(|ctx| settle(row, op, byte, ctx)).collect();
    let head = modrm.is_some() as usize;

    let mut l = Leaf { valid: 0, stop: 0, tail: Tail::None, flow: 0, name: 3, rules: 0, scale: 0 };
    let mut no_mem = None;
    let mut rules = None;
    let mut rest = vec![];
    for (c, s) in &seen {
        let mut left = s.used - head;
        if !s.valid && left == 0 {
            l.stop |= 1 << c.ctx;
            continue;
        }
        if mem {
            // `byte` asks for a SIB byte and a disp32.
            let skipped = left < 5;
            left -= if skipped { 0 } else { 5 };
            assert_eq!(*no_mem.get_or_insert(skipped), skipped, "{what}");
        }
        rest.push((*c, s, left));
        if s.valid {
            l.valid |= 1 << c.ctx;
            let now = (flow_index(&s.insn), name_index(&s.insn), rules_of(row, op, modrm, *c, &s.insn));
            assert_eq!(*rules.get_or_insert(now), now, "{what}");
        }
        if row.space == EVEX && mem && s.valid && c.ctx < 16 {
            let scaled = probe(row, op, 0x44 | reg << 3, 1, *c).insn.memory_displacement64();
            assert!(scaled.is_power_of_two(), "{what}");
            l.scale |= u64::from(scaled.trailing_zeros()) << (c.ctx * 4);
        }
    }
    if row.space != EVEX {
        // Fill in the contexts that can't occur here, so that equal opcodes get equal leaves.
        let same = |mask: u32| {
            let near = |c: u32| [c & 3, c & 1, c & 3 ^ 2, c & 1 ^ 2].into_iter().chain([0, 2]);
            let known: Vec<u32> = contexts(row).collect();
            let from = |c| near(c).find(|n| known.contains(n)).unwrap();
            (0..32).fold(0, |all, c| all | (mask >> from(c) & 1) << c)
        };
        (l.valid, l.stop) = (same(l.valid), same(l.stop));
    }
    if let Some((flow, name, rules)) = rules {
        (l.flow, l.name, l.rules) = (flow, name, rules);
    }
    if no_mem == Some(true) {
        l.rules |= NO_MEM;
    }
    let fits = |tail: &Tail| {
        rest.iter().all(|(c, s, left)| {
            let (bytes, imm, kind) = expect(*tail, row.long, c.ctx, c.addr);
            let moffs = *tail == Tail::Moffs;
            *left == bytes
                && (!s.valid
                    || s.imm == imm && telling_kind(&s.insn) == kind && (modrm.is_some() || moffs == (s.disp != 0)))
        })
    };
    l.tail = *TAILS[..15].iter().find(|t| fits(t)).unwrap_or_else(|| panic!("no tail fits {what}"));
    l
}

/// Changes one thing at a time in the valid encoding `c`.
fn rules_of(row: Row, op: u8, modrm: Option<u8>, c: Config, insn: &Instruction) -> u64 {
    let byte = modrm.unwrap_or(0xC0);
    let mem = modrm.is_some() && byte >> 6 != 3;
    let (reg, rm) = (byte >> 3 & 7, byte & 7);
    let ok_with = |byte: u8, c: Config| probe(row, op, byte, 0, c).valid;
    let ok = |c: Config| ok_with(byte, c);
    let mut rules = 0;
    let mut rule = |bit: u64, broken: bool| rules |= if broken { bit } else { 0 };

    if row.space == LEGACY {
        rule(LOCK, ok(Config { lock: true, ..c }));
        rule(XLAT, insn.memory_index() == Register::AL);
    }
    if modrm.is_some() && row.long {
        rule(R_CLEAR, !ok(Config { r: true, ..c }));
        rule(R2_CLEAR, row.space == EVEX && !ok(Config { r2: true, ..c }));
        rule(B_CLEAR, !mem && !ok(Config { b: true, ..c }));
    }
    if row.space == EVEX && c.ctx < 16 {
        rule(K_NONE, !ok(Config { aaa: 1, ..c }));
        rule(K_SOME, !ok(Config { aaa: 0, ..c }));
    }
    if row.space == EVEX && c.ctx >= 16 {
        let mut plain = Config { ctx: c.ctx - 16, ..c };
        rule(K_NONE, !ok(plain));
        plain.aaa = 0;
        rule(K_SOME, !ok(plain));
    }
    let other = if mem { c.index } else { rm };
    if row.space != LEGACY {
        // A register that no operand of `c` uses.
        let free = (1..8).find(|&v| v != reg && v != other && v != c.vvvv).unwrap();
        let clear = !ok(Config { vvvv: free, ..c });
        rule(V_CLEAR, clear);
        rule(V_LOW, !clear && row.long && !ok(Config { vvvv: free + 8, ..c }));
        rule(REG_NOT_V, !clear && !ok(Config { vvvv: reg, ..c }));
        if insn.memory_index() >= Register::XMM0 {
            rule(REG_NOT_RM, !ok(Config { index: reg, ..c }));
            rule(V_NOT_RM, !clear && !ok(Config { vvvv: other, ..c }));
        } else if !mem && ok_with(0xC0 | reg << 3 | free, c) {
            rule(REG_NOT_RM, !ok_with(0xC0 | reg << 3 | reg, c));
            rule(V_NOT_RM, !clear && !ok(Config { vvvv: other, ..c }));
        }
    }
    if mem {
        let no_sib = 0x80 | reg << 3;
        let sib = !ok_with(no_sib, c);
        rule(SIB, sib);
        rule(VSIB, insn.memory_index() >= Register::XMM0);
        let other_size = Config { addr: true, ..c };
        let mpx = match row.long {
            true => !sib && probe(row, op, no_sib, 0, other_size).insn.memory_base() == Register::RAX,
            false => !sib && !ok(other_size),
        };
        rule(MPX, mpx);
        rule(NO_RIP, row.long && !sib && !ok_with(reg << 3 | 5, c));
    } else {
        rule(ADDR32, if row.long { c.addr } else { !ok(Config { addr: true, ..c }) });
    }
    rules
}

/// Whether `x86.blood` takes these for a prefix or an escape before it gets to the table.
fn handled_before(row: Row, op: u8, modrm: u8) -> bool {
    row.space == LEGACY
        && match (row.map, op) {
            (0, 0x26 | 0x2E | 0x36 | 0x3E | 0x64..=0x67 | 0xF0 | 0xF2 | 0xF3 | 0x0F) => true,
            (0, 0x40..=0x4F) => row.long,
            (0, 0x62 | 0xC4 | 0xC5) => row.long || modrm >= 0xC0,
            (0, 0x8F) => modrm & 0x1F >= 8,
            (1, 0x38 | 0x3A) => true,
            _ => false,
        }
}

fn has_modrm(row: Row, op: u8) -> bool {
    if row.space == EVEX {
        return true;
    }
    let mut used = 0;
    for next in (0..=255).filter(|&m| !handled_before(row, op, m)) {
        for ctx in contexts(row) {
            let (_, s) = settle(row, op, next, ctx);
            if s.valid {
                return s.used != s.imm.0 + s.imm.1 + s.disp;
            }
            used = used.max(s.used);
        }
    }
    used != 0
}

/// Leaves of one opcode, and how to pick one: 0 the only one, 1 by memory or register form, 2 by form and reg,
/// 3 by reg for memory and by reg and rm for registers.
fn class(row: Row, op: u8) -> (usize, Vec<Leaf>) {
    let nothing = Leaf { valid: 0, stop: !0, tail: Tail::None, flow: 0, name: 3, rules: 0, scale: 0 };
    if row.space == LEGACY && row.map == 1 && op == 0x0F {
        let l = Leaf { valid: !0, stop: 0, tail: Tail::Suffix, ..nothing };
        return (1, vec![l.clone(), l]);
    }
    if (0..=255).all(|m| handled_before(row, op, m)) {
        return (0, vec![nothing]);
    }
    if !has_modrm(row, op) {
        return (0, vec![leaf(row, op, None)]);
    }
    let known = |m: u8| (!handled_before(row, op, m)).then(|| leaf(row, op, Some(m)));
    let mut mem: Vec<_> = (0..8).map(|r| known(0x84 | r << 3)).collect();
    let mut reg: Vec<_> = (0..64).map(|m| known(0xC0 | m)).collect();
    let last = mem.iter().flatten().last().unwrap().clone();
    for l in mem.iter_mut().chain(&mut reg) {
        l.get_or_insert(last.clone());
    }
    let mem: Vec<Leaf> = mem.into_iter().flatten().collect();
    let mut reg: Vec<Leaf> = reg.into_iter().flatten().collect();
    for r in 0..8 {
        // The rule that reg and rm differ hides everything else about the ModRM bytes that break it.
        if reg[r * 9 ^ 1].rules & REG_NOT_RM != 0 {
            reg[r * 9] = reg[r * 9 ^ 1].clone();
        }
    }
    let by_reg = (0..64).all(|m| reg[m] == reg[m & 56]);
    let flat = by_reg && (0..8).all(|r| reg[r * 8] == reg[0] && mem[r] == mem[0]);
    if flat {
        (1, vec![mem[0].clone(), reg[0].clone()])
    } else if by_reg {
        (2, mem.into_iter().chain(reg.into_iter().step_by(8)).collect())
    } else {
        (3, mem.into_iter().chain(reg).collect())
    }
}

/// Items stored once, in order of first use.
struct Pool<T> {
    items: Vec<T>,
    ids: HashMap<T, usize>,
}

impl<T: Clone + Eq + std::hash::Hash> Pool<T> {
    fn new() -> Self {
        Pool { items: vec![], ids: HashMap::new() }
    }

    fn id(&mut self, item: T) -> usize {
        *self.ids.entry(item).or_insert_with_key(|item| {
            self.items.push(item.clone());
            self.items.len() - 1
        })
    }
}

/// How `x86.blood` reads a tail and what it reports.
fn ending(tail: Tail, long: bool, ctx: u32) -> usize {
    use OpKind::*;
    let (bytes, (first, second), kind) = expect(tail, long, ctx, false);
    let use_as = match (tail, kind) {
        (Tail::Is4, _) => "HIDDEN",
        (Tail::Moffs, _) => "ABSOLUTE",
        (Tail::Suffix, _) => "SUFFIX",
        (_, None) => "PLAIN",
        (_, Some(Immediate32 | Immediate64)) => "UNSIGNED",
        (_, Some(Immediate32to64)) => "SIGNED",
        (_, Some(NearBranch16)) => "NEAR16",
        (_, Some(NearBranch32 | NearBranch64)) => "NEAR",
        _ => "FAR",
    };
    let first = if use_as == "HIDDEN" { bytes } else { first };
    first | second << 4 | USES.iter().position(|u| u.0 == use_as).unwrap() << 8
}

const USES: [(&str, &str); 9] = [
    ("PLAIN", "Immediates whose value nobody asks for."),
    ("HIDDEN", "A register number, which isn't reported."),
    ("UNSIGNED", "An immediate to report, zero-extended."),
    ("SIGNED", "An immediate to report, sign-extended."),
    ("NEAR", "A branch offset."),
    ("NEAR16", "A branch offset with a 16-bit target."),
    ("FAR", "A far pointer."),
    ("ABSOLUTE", "An absolute address, as wide as the address size."),
    ("SUFFIX", "The 3DNow! opcode, valid if `SUFFIXES` has its bit."),
];

fn array(out: &mut String, doc: &str, name: &str, ty: &str, items: &[u64]) {
    let digits = match ty {
        "u16" => 4,
        _ => 0,
    };
    write!(out, "\n/// {doc}\npriv const {name}: [{ty}; {}] = [", items.len()).unwrap();
    let mut column = usize::MAX;
    for item in items {
        let text = format!("0x{item:0digits$X},");
        if column > 118 - text.len() {
            out.push_str("\n    ");
            column = 4;
        } else {
            out.push(' ');
            column += 1;
        }
        out.push_str(&text);
        column += text.len();
    }
    out.push_str("\n]\n");
}

fn main() {
    let mut rows = vec![];
    for long in [true, false] {
        for space in 0..4 {
            for map in 0..MAPS[space] {
                rows.extend((0..4).map(|pp| Row { long, space, map, pp }));
            }
        }
    }
    let table: Vec<Vec<(usize, Vec<Leaf>)>> = std::thread::scope(|s| {
        let jobs: Vec<_> =
            rows.iter().map(|&row| s.spawn(move || (0..=255).map(|op| class(row, op)).collect())).collect();
        jobs.into_iter().map(|j| j.join().unwrap()).collect()
    });

    let (mut leaves, mut blocks, mut starts) = (Pool::new(), Pool::new(), HashMap::new());
    let (mut picks, mut lines) = (vec![], vec![]);
    for (i, (shape, l)) in table.into_iter().flatten().enumerate() {
        let ids: Vec<usize> = l.into_iter().map(|l| leaves.id(l)).collect();
        let start = *starts.entry(ids.clone()).or_insert_with(|| {
            picks.windows(ids.len()).position(|w| w == ids).unwrap_or_else(|| {
                picks.extend(&ids);
                picks.len() - ids.len()
            })
        });
        if i % 16 == 0 {
            lines.push(vec![]);
        }
        lines.last_mut().unwrap().push(start << 2 | shape);
    }
    let lines: Vec<usize> = lines.into_iter().map(|l| blocks.id(l)).collect();

    let (mut masks, mut scales) = (Pool::new(), Pool::new());
    let leaves: Vec<u64> = leaves
        .items
        .iter()
        .map(|l| {
            let mask = masks.id(u64::from(l.valid) | u64::from(l.stop) << 32) as u64;
            let scale = scales.id(l.scale) as u64;
            assert!(mask < 256 && scale < 256 && l.rules < 1 << 18);
            let tail = l.tail as u64;
            l.rules | tail << 18 | u64::from(l.flow) << 22 | u64::from(l.name) << 26 | mask << 28 | scale << 36
        })
        .collect();
    assert_eq!(scales.items[0], 0);
    let ends: Vec<u64> = TAILS
        .iter()
        .flat_map(|&t| [false, true].map(|long| (0..4).map(move |ctx| ending(t, long, ctx) as u64)))
        .flatten()
        .collect();
    let mut suffixes = [0u64; 4];
    for op in 0..=255u8 {
        let code = [0x0F, 0x0F, 0xC0, op];
        let valid = !Decoder::new(64, &code, DecoderOptions::NONE).decode().is_invalid();
        suffixes[op as usize >> 6] |= u64::from(valid) << (op & 63);
    }

    let wide = |v: &[usize]| v.iter().map(|&x| u16::try_from(x).unwrap().into()).collect::<Vec<u64>>();
    let mut out =
        String::from("// Generated by tools/x86table from iced-x86 1.22 (MIT). Don't edit.\nnamespace sigmaker.x86\n");
    for (name, bit, doc) in RULES {
        write!(out, "\n/// {doc}\npriv const {name}: u64 = 0x{bit:X}\n").unwrap();
    }
    let checked: u64 = RULES.iter().map(|r| r.1).filter(|&bit| bit >= R_CLEAR).sum();
    write!(out, "\n/// The bits above that can make a valid opcode invalid.\npriv const RULES: u64 = 0x{checked:X}\n")
        .unwrap();
    for (i, (name, doc)) in USES.iter().enumerate() {
        write!(out, "\n/// {doc}\npriv const {name}: u64 = {i}\n").unwrap();
    }
    array(&mut out, "Block of each 16 opcodes of a row.", "ROWS", "u16", &wide(&lines));
    array(
        &mut out,
        "Start in `PICKS` << 2 | shape, 16 opcodes to a block.",
        "BLOCKS",
        "u16",
        &wide(&blocks.items.concat()),
    );
    array(&mut out, "Leaf of each form of an opcode.", "PICKS", "u16", &wide(&picks));
    let doc = "Rules | tail << 18 | flow << 22 | name << 26 | index in `MASKS` << 28 | index in `SCALES` << 36.";
    array(&mut out, doc, "LEAVES", "u64", &leaves);
    let doc = "Contexts an opcode is valid in, and << 32 those in which nothing is read after ModRM.";
    array(&mut out, doc, "MASKS", "u64", &masks.items);
    array(
        &mut out,
        "log2 of the disp8 scale, a nibble for each EVEX context without z.",
        "SCALES",
        "u64",
        &scales.items,
    );
    let doc = "First size | second size << 4 | use << 8, for tail << 3 | 64-bit << 2 | the low bits of the context.";
    array(&mut out, doc, "ENDS", "u16", &ends);
    array(&mut out, "Valid 3DNow! opcodes.", "SUFFIXES", "u64", &suffixes);
    print!("{out}");
    let bytes = 2 * (lines.len() + blocks.items.len() * 16 + picks.len() + ends.len())
        + 8 * (leaves.len() + masks.items.len() + scales.items.len() + 4);
    eprintln!("{} leaves, {} blocks, {} picks, {bytes} bytes", leaves.len(), blocks.items.len(), picks.len());
}
