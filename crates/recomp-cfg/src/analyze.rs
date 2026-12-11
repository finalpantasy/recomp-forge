//! Driver (seeding, parallel rounds, no-return fixpoint) and per-function recursive descent.

use crate::{a64, manifest::Manifest, seeds, x86};
use iced_x86::Instruction;
use rayon::prelude::*;
use recomp_core::{Addr, Arch, Block, Edge, EdgeKind, Function, Image, Program};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::time::{Duration, Instant};

/// Largest switch accepted from code analysis.
pub(crate) const MAX_CASES: u64 = 4096;
/// Safety stop only: entries and no-return sets only grow, so the rounds end on their own.
const MAX_ROUNDS: usize = 100_000;

/// What an instruction does to control flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    Next,
    Jump(u64),
    Cond(u64),
    Call(u64),
    /// Indirect call; the pointer slot address when it is a single fixed slot (import).
    IndCall(Option<u64>),
    Ret,
    IndJump,
    /// Trap / halt: no successor.
    Stop,
}

#[derive(Clone, Copy)]
pub(crate) enum Raw {
    X86(Instruction),
    A64(u32),
}

#[derive(Clone, Copy)]
pub(crate) struct Node {
    pub len: u32,
    pub flow: Flow,
    pub raw: Raw,
}

/// Decoded instructions of the function so far, with fall-through predecessor links.
#[derive(Clone, Copy)]
pub(crate) struct Hist<'a> {
    pub nodes: &'a BTreeMap<u64, Node>,
    pub prev: &'a HashMap<u64, u64>,
    /// First jump or taken-branch predecessor, used when a block has no fall-through one.
    pub jprev: &'a HashMap<u64, u64>,
    /// Prefer the jump predecessor at joins (the second path tried when the first fails).
    pub jump_first: bool,
}

impl<'a> Hist<'a> {
    /// The same history, taking the other predecessor at joins.
    pub fn alt(self) -> Self {
        Hist { jump_first: !self.jump_first, ..self }
    }
    /// Instructions before `from`, nearest first: the fall-through predecessor, else the first
    /// jump that reached the block. Stops at calls.
    /// Like [`Hist::back`], but walks up to `limit` instructions and through calls (for a
    /// callee-saved register set once, far above its use).
    pub fn back_far(self, from: u64, limit: u32) -> impl Iterator<Item = (u64, &'a Node)> + 'a {
        let (mut cur, mut left) = (from, limit);
        std::iter::from_fn(move || {
            if left == 0 {
                return None;
            }
            left -= 1;
            let p = if self.jump_first {
                *self.jprev.get(&cur).or_else(|| self.prev.get(&cur))?
            } else {
                *self.prev.get(&cur).or_else(|| self.jprev.get(&cur))?
            };
            cur = p;
            Some((p, self.nodes.get(&p)?))
        })
    }
    pub fn back(self, from: u64) -> impl Iterator<Item = (u64, &'a Node)> + 'a {
        let (mut cur, mut left) = (from, 32u32);
        std::iter::from_fn(move || {
            if left == 0 {
                return None;
            }
            left -= 1;
            let p = if self.jump_first {
                *self.jprev.get(&cur).or_else(|| self.prev.get(&cur))?
            } else {
                *self.prev.get(&cur).or_else(|| self.jprev.get(&cur))?
            };
            let n = self.nodes.get(&p)?;
            if matches!(n.flow, Flow::Call(_) | Flow::IndCall(_)) {
                return None;
            }
            cur = p;
            Some((p, n))
        })
    }
}

/// Result of indirect-jump analysis.
pub(crate) enum Ind {
    Table { table: Option<u64>, targets: Vec<u64> },
    Tail,
    Unknown,
}

/// Case count from the bound compare, and the byte index table of a two-level switch.
pub(crate) struct Bound {
    pub count: u64,
    pub byte_tab: Option<u64>,
}

/// Targets per case index. With a byte index table, `entry` is read up to max(index)+1.
pub(crate) fn table_targets(img: &Image, b: &Bound, entry: impl Fn(u64) -> Option<u64>) -> Option<Vec<u64>> {
    match b.byte_tab {
        None => (0..b.count).map(entry).collect(),
        Some(bt) => {
            let idx = img.read(Addr(bt), b.count as usize)?;
            let n = *idx.iter().max()? as u64 + 1;
            let ptrs: Vec<u64> = (0..n).map(&entry).collect::<Option<_>>()?;
            Some(idx.iter().map(|&i| ptrs[i as usize]).collect())
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Seed extra functions from prologues found in code no function covers.
    pub scan_gaps: bool,
    /// Ignore the binary's symbol table (score discovery against it instead).
    pub ignore_symbols: bool,
    /// Do not seed functions from code pointers (lea/adr references, relocated or aligned
    /// data words) that land in code no function covers.
    pub no_pointer_seeds: bool,
    /// Extra function entries (PLT stubs) and names for entries without a symbol.
    pub extra_entries: Vec<u64>,
    pub names: HashMap<u64, String>,
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub functions: usize,
    pub blocks: usize,
    pub jump_tables: usize,
    pub unresolved_indirect: usize,
    pub tail_calls: usize,
    pub no_return: usize,
    pub bad_targets: usize,
    pub fde_seeds: usize,
    /// Functions whose entry lies inside another function's unwind range (alternate entries:
    /// unbounded jump-table targets or pointer seeds; they lift the owner's code they reach).
    pub interior_entries: usize,
    pub rounds: usize,
    pub analyses: usize,
    pub elapsed: Duration,
}

impl fmt::Display for Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "functions            {}", self.functions)?;
        writeln!(f, "blocks               {}", self.blocks)?;
        writeln!(f, "jump tables          {}", self.jump_tables)?;
        writeln!(f, "unresolved indirect  {}", self.unresolved_indirect)?;
        writeln!(f, "tail calls           {}", self.tail_calls)?;
        writeln!(f, "no-return functions  {}", self.no_return)?;
        writeln!(f, "dropped bad targets  {}", self.bad_targets)?;
        writeln!(f, "FDE seeds            {}", self.fde_seeds)?;
        writeln!(f, "interior entries     {}", self.interior_entries)?;
        writeln!(f, "rounds / analyses    {} / {}", self.rounds, self.analyses)?;
        write!(f, "time                 {:.3} s", self.elapsed.as_secs_f64())
    }
}

struct Ctx<'a> {
    img: &'a Image,
    man: &'a Manifest,
    entries: &'a HashSet<u64>,
    /// The same entries, sorted.
    sorted: &'a [u64],
    noreturn: &'a HashSet<u64>,
    ranges: &'a HashMap<u64, Vec<(u64, u64)>>,
    /// Every unwind range `(start, end, owner entry)`, sorted by start, non-overlapping.
    unwind: &'a [(u64, u64, u64)],
}

fn in_ranges(r: &[(u64, u64)], a: u64) -> bool {
    r.iter().any(|&(s, e)| a >= s && a < e)
}

/// Sorted `(start, end, owner)` list of the unwind ranges (`.eh_frame` FDEs, `.pdata`).
fn unwind_index(ranges: &HashMap<u64, Vec<(u64, u64)>>) -> Vec<(u64, u64, u64)> {
    let mut v: Vec<(u64, u64, u64)> =
        ranges.iter().flat_map(|(&o, r)| r.iter().filter(|x| x.1 > x.0).map(move |&(s, e)| (s, e, o))).collect();
    v.sort_unstable();
    v
}

/// The owner entry of the unwind range holding `a`, if any.
fn unwind_owner(iv: &[(u64, u64, u64)], a: u64) -> Option<u64> {
    let i = iv.partition_point(|x| x.0 <= a);
    let x = iv[..i].last()?;
    (a < x.1).then_some(x.2)
}

/// `a` lies inside an unwind range but is not where that range starts: a block, not a function.
pub(crate) fn unwind_interior(iv: &[(u64, u64, u64)], a: u64) -> bool {
    let i = iv.partition_point(|x| x.0 <= a);
    iv[..i].last().is_some_and(|x| a > x.0 && a < x.1)
}

impl Ctx<'_> {
    fn can_decode(&self, a: u64) -> bool {
        self.img.is_exec(Addr(a)) && !self.man.is_data(a)
    }
    /// Code ranges the function at `entry` owns: its own unwind ranges, or, for an entry that
    /// lies inside another function's unwind range (a jump-table target or pointer seed in the
    /// middle of a function), that function's ranges. Such an entry is an alternate way into
    /// the owner's body, so it lifts the owner's code it reaches as its own blocks.
    fn own_ranges(&self, entry: u64) -> Option<&Vec<(u64, u64)>> {
        self.ranges.get(&entry).or_else(|| self.ranges.get(&unwind_owner(self.unwind, entry)?))
    }
    /// `t` is inside the unwind range of the function at `entry` (so a branch there stays local
    /// even when `t` is also some other function's entry).
    fn local(&self, entry: u64, t: u64) -> bool {
        self.own_ranges(entry).is_some_and(|r| in_ranges(r, t)) && self.can_decode(t)
    }
    /// Falling through or branching to `t` enters another function.
    fn enters_other(&self, entry: u64, t: u64) -> bool {
        t != entry && self.entries.contains(&t) && !self.local(entry, t)
    }
    /// A direct jump from function `entry` to `t` leaves the function.
    fn is_tail(&self, entry: u64, t: u64) -> bool {
        if t == entry || self.local(entry, t) {
            return false;
        }
        self.entries.contains(&t)
            || !self.can_decode(t)
            || match self.own_ranges(entry) {
                Some(_) => true,
                // No unwind range: a jump below the entry, or at or past the next known
                // entry, leaves the function.
                None => t < entry || self.next_entry(entry).is_some_and(|n| t >= n),
            }
    }
    fn next_entry(&self, entry: u64) -> Option<u64> {
        let i = self.sorted.partition_point(|&e| e <= entry);
        self.sorted.get(i).copied()
    }
}

struct FnOut {
    func: Function,
    /// Direct call and jump targets (re-analyze when one becomes an entry or no-return).
    refs: Vec<u64>,
    new_entries: Vec<u64>,
    /// Code addresses formed by lea/adr/adrp that land outside this function (pointer seeds).
    code_refs: Vec<u64>,
    tail_targets: Vec<u64>,
    has_exit: bool,
    bad_targets: usize,
}

impl FnOut {
    fn is_noreturn(&self, nr: &HashSet<u64>) -> bool {
        !self.func.blocks.is_empty() && !self.has_exit && self.tail_targets.iter().all(|t| nr.contains(t))
    }
}

fn ed(kind: EdgeKind, t: Option<u64>) -> Edge {
    Edge { kind, target: t.map(Addr) }
}

fn decode(img: &Image, pc: u64) -> Option<Node> {
    match img.arch {
        Arch::Aarch64 => a64::decode(img, pc),
        Arch::X86 | Arch::X86_64 => x86::decode(img, pc),
    }
}

fn resolve(img: &Image, h: Hist, pc: u64, n: &Node) -> Ind {
    match n.raw {
        Raw::X86(i) => x86::resolve(img, h, &i),
        Raw::A64(w) => a64::resolve(img, h, pc, w),
    }
}

fn analyze_fn(ctx: &Ctx, entry: u64) -> FnOut {
    use EdgeKind::*;
    let img = ctx.img;
    let mut nodes: BTreeMap<u64, Node> = BTreeMap::new();
    let mut prev: HashMap<u64, u64> = HashMap::new();
    let mut jprev: HashMap<u64, u64> = HashMap::new();
    let mut code_refs: Vec<u64> = Vec::new();
    let mut term_edges: HashMap<u64, Vec<Edge>> = HashMap::new();
    let mut leaders: HashSet<u64> = HashSet::from([entry]);
    let mut tables = Vec::new();
    let mut refs = Vec::new();
    let mut new_entries = Vec::new();
    let ranges = ctx.own_ranges(entry);
    let mut stack = vec![entry];
    // A path ran into bytes that do not decode: the function is not fully known.
    let mut incomplete = false;

    let mut pending_ind: Vec<(u64, Node)> = Vec::new();
    loop {
    while let Some(start) = stack.pop() {
        let mut pc = start;
        loop {
            if nodes.contains_key(&pc) {
                break;
            }
            if !ctx.can_decode(pc) {
                incomplete = true;
                break;
            }
            let Some(node) = decode(img, pc) else {
                incomplete = true;
                break;
            };
            let next = pc.wrapping_add(node.len as u64);
            // Running into the next function's entry leaves this function.
            let next_is_entry = ctx.enters_other(entry, next);
            let mut ev: Vec<Edge> = Vec::new();
            let (mut term, mut ft) = (true, false);
            let cref = match node.raw {
                Raw::X86(i) => x86::code_ref(&i, img.arch.bitness()),
                Raw::A64(w) => a64::code_ref(Hist { nodes: &nodes, prev: &prev, jprev: &jprev, jump_first: false }, pc, w),
            };
            if let Some(t) = cref.filter(|&t| ctx.can_decode(t)) {
                code_refs.push(t);
            }
            match node.flow {
                Flow::Next => {
                    if next_is_entry {
                        ev.push(ed(TailCall, Some(next)));
                    } else {
                        term = false;
                        ft = true;
                    }
                }
                Flow::Jump(t) => {
                    refs.push(t);
                    if ctx.man.tailcalls.contains(&pc) || ctx.is_tail(entry, t) {
                        ev.push(ed(TailCall, Some(t)));
                        if ctx.can_decode(t) && !ctx.entries.contains(&t) {
                            new_entries.push(t);
                        }
                    } else {
                        ev.push(ed(Jump, Some(t)));
                        jprev.entry(t).or_insert(pc);
                        leaders.insert(t);
                        stack.push(t);
                    }
                }
                Flow::Cond(t) => {
                    refs.push(t);
                    if ctx.man.tailcalls.contains(&pc) || ctx.is_tail(entry, t) {
                        ev.push(ed(TailCall, Some(t)));
                        if ctx.can_decode(t) && !ctx.entries.contains(&t) {
                            new_entries.push(t);
                        }
                    } else {
                        ev.push(ed(CondTaken, Some(t)));
                        jprev.entry(t).or_insert(pc);
                        leaders.insert(t);
                        stack.push(t);
                    }
                    if next_is_entry {
                        ev.push(ed(TailCall, Some(next)));
                    } else {
                        ev.push(ed(CondFallthrough, Some(next)));
                        leaders.insert(next);
                        ft = true;
                    }
                }
                Flow::Call(t) => {
                    refs.push(t);
                    if ctx.can_decode(t) && !ctx.entries.contains(&t) {
                        new_entries.push(t);
                    }
                    if ctx.noreturn.contains(&t) {
                        ev.push(ed(NoReturnCall, Some(t)));
                        // A trap right after a no-return call (int3, ud2, brk) still belongs to the function.
                        if !ctx.entries.contains(&next) && ctx.can_decode(next) && decode(img, next).is_some_and(|n| n.flow == Flow::Stop) {
                            leaders.insert(next);
                            stack.push(next);
                        }
                    } else if next_is_entry {
                        ev.push(ed(Call, Some(t)));
                        ev.push(ed(TailCall, Some(next)));
                    } else {
                        ev.push(ed(Call, Some(t)));
                        ev.push(ed(Fallthrough, Some(next)));
                        leaders.insert(next);
                        ft = true;
                    }
                }
                Flow::IndCall(slot) => {
                    if slot.is_some_and(|s| ctx.noreturn.contains(&s)) {
                        ev.push(ed(NoReturnCall, None));
                    } else if next_is_entry {
                        ev.push(ed(IndirectCall, None));
                        ev.push(ed(TailCall, Some(next)));
                    } else {
                        ev.push(ed(IndirectCall, None));
                        ev.push(ed(Fallthrough, Some(next)));
                        leaders.insert(next);
                        ft = true;
                    }
                }
                Flow::Ret => ev.push(ed(Return, None)),
                Flow::IndJump => {
                    let ind = if let Some(ts) = ctx.man.jumptables.get(&pc) {
                        Ind::Table { table: None, targets: ts.clone() }
                    } else if ctx.man.tailcalls.contains(&pc) {
                        Ind::Tail
                    } else {
                        let h = Hist { nodes: &nodes, prev: &prev, jprev: &jprev, jump_first: false };
                        let r = resolve(img, h, pc, &node);
                        settle(ctx, entry, ranges, h, &node, r)
                    };
                    match ind {
                        Ind::Table { table, targets } => {
                            let mut seen = HashSet::new();
                            for &t in &targets {
                                if seen.insert(t) {
                                    // Re-check the table when a target later turns out to be an entry.
                                    refs.push(t);
                                    jprev.entry(t).or_insert(pc);
                                    ev.push(ed(JumpTable, Some(t)));
                                    leaders.insert(t);
                                    stack.push(t);
                                }
                            }
                            tables.push(recomp_core::JumpTable {
                                jump: Addr(pc),
                                table: table.map(Addr),
                                targets: targets.into_iter().map(Addr).collect(),
                            });
                        }
                        Ind::Tail => ev.push(ed(TailCall, None)),
                        Ind::Unknown => {
                            ev.push(ed(IndirectJump, None));
                            if !ctx.man.jumptables.contains_key(&pc) {
                                pending_ind.push((pc, node));
                            }
                        }
                    }
                }
                Flow::Stop => {}
            }
            if term {
                term_edges.insert(pc, ev);
            }
            nodes.insert(pc, node);
            if !ft {
                break;
            }
            prev.insert(next, pc);
            pc = next;
        }
    }

        // Indirect jumps resolved before every path into them was decoded: try again with the
        // whole function known; a new table adds blocks, so repeat until nothing changes.
        let mut again = false;
        for (pc, node) in std::mem::take(&mut pending_ind) {
            let h = Hist { nodes: &nodes, prev: &prev, jprev: &jprev, jump_first: false };
            let r = resolve(img, h, pc, &node);
            match settle(ctx, entry, ranges, h, &node, r) {
                Ind::Table { table, targets } => {
                    let (mut ev, mut seen) = (Vec::new(), HashSet::new());
                    for &t in &targets {
                        if seen.insert(t) {
                            ev.push(ed(EdgeKind::JumpTable, Some(t)));
                            refs.push(t);
                            jprev.entry(t).or_insert(pc);
                            leaders.insert(t);
                            stack.push(t);
                        }
                    }
                    term_edges.insert(pc, ev);
                    tables.push(recomp_core::JumpTable {
                        jump: Addr(pc),
                        table: table.map(Addr),
                        targets: targets.into_iter().map(Addr).collect(),
                    });
                    again = true;
                }
                _ => pending_ind.push((pc, node)),
            }
        }
        if !again {
            break;
        }
    }

    // Form blocks: split at leaders, at terminators and at gaps.
    let mut blocks: Vec<Block> = Vec::new();
    let mut cur: Option<(u64, u64)> = None;
    let close_open = |cur: (u64, u64), blocks: &mut Vec<Block>| {
        let edges = if nodes.contains_key(&cur.1) { vec![ed(Fallthrough, Some(cur.1))] } else { Vec::new() };
        blocks.push(Block { start: Addr(cur.0), end: Addr(cur.1), edges });
    };
    for (&a, n) in &nodes {
        let end = a + n.len as u64;
        match cur {
            Some((s, e)) if e == a && !leaders.contains(&a) => cur = Some((s, end)),
            Some(c) => {
                close_open(c, &mut blocks);
                cur = Some((a, end));
            }
            None => cur = Some((a, end)),
        }
        if let Some(ev) = term_edges.remove(&a) {
            let (s, e) = cur.take().unwrap();
            blocks.push(Block { start: Addr(s), end: Addr(e), edges: ev });
        }
    }
    if let Some(c) = cur {
        close_open(c, &mut blocks);
    }

    // Internal edges must land on a decoded instruction.
    let mut bad_targets = 0;
    // An incomplete function is never inferred no-return (that would cut its callers short).
    let (mut has_exit, mut tail_targets) = (incomplete, Vec::new());
    for b in &mut blocks {
        b.edges.retain(|e| {
            let internal = matches!(e.kind, Fallthrough | Jump | CondTaken | CondFallthrough | JumpTable);
            let ok = !internal || e.target.is_some_and(|t| nodes.contains_key(&t.0));
            if !ok {
                bad_targets += 1;
            }
            ok
        });
        for e in &b.edges {
            match (e.kind, e.target) {
                (Return | IndirectJump, _) | (TailCall, None) => has_exit = true,
                (TailCall, Some(t)) => tail_targets.push(t.0),
                _ => {}
            }
        }
    }
    refs.sort_unstable();
    refs.dedup();
    new_entries.sort_unstable();
    new_entries.dedup();
    code_refs.retain(|&t| !nodes.range(..=t).next_back().is_some_and(|(&a, n)| t < a + n.len as u64));
    code_refs.sort_unstable();
    code_refs.dedup();
    FnOut {
        func: Function { entry: Addr(entry), name: None, blocks, jump_tables: tables, no_return: false },
        refs,
        code_refs,
        new_entries,
        tail_targets,
        has_exit,
        bad_targets,
    }
}

/// A recovered table is kept only if every target is decodable code inside the function.
fn validate(ctx: &Ctx, entry: u64, ranges: Option<&Vec<(u64, u64)>>, ind: Ind) -> Ind {
    if let Ind::Table { targets, .. } = &ind {
        let bad = targets.is_empty()
            || targets.iter().any(|&t| {
                !ctx.can_decode(t) || ranges.is_some_and(|r| !in_ranges(r, t)) || ctx.enters_other(entry, t)
            });
        if bad {
            return Ind::Unknown;
        }
    }
    ind
}

/// [`validate`], then, for a pointer-table jump the code does not bound (an index built from
/// `setcc` bits, say), the table read while its entries stay inside the function's unwind
/// range. The unwind range is exact for compiler output, so an entry outside it (or a zero,
/// or the next table's first pointer into another function) ends the table.
fn settle(ctx: &Ctx, entry: u64, ranges: Option<&Vec<(u64, u64)>>, h: Hist, n: &Node, r: Ind) -> Ind {
    match validate(ctx, entry, ranges, r) {
        Ind::Unknown => {}
        o => return o,
    }
    let (Some(rg), Raw::X86(i)) = (ranges, n.raw) else { return Ind::Unknown };
    let Some(tb) = x86::table_base(ctx.img, h, &i) else { return Ind::Unknown };
    if ctx.img.is_exec(Addr(tb)) {
        return Ind::Unknown;
    }
    let ps = ctx.img.arch.pointer_size() as u64;
    let mut targets = Vec::new();
    for k in 0..MAX_CASES {
        let Some(t) = ctx.img.read_ptr(Addr(tb.wrapping_add(k * ps))).map(|a| a.0) else { break };
        if !in_ranges(rg, t) || !ctx.can_decode(t) || ctx.enters_other(entry, t) {
            break;
        }
        targets.push(t);
    }
    if targets.len() < 2 {
        return Ind::Unknown;
    }
    Ind::Table { table: Some(tb), targets }
}

fn align_up(a: u64, n: u64) -> u64 {
    (a + n - 1) & !(n - 1)
}

const PRO64: &[&[u8]] = &[
    &[0x48, 0x89, 0x5c, 0x24],
    &[0x48, 0x89, 0x4c, 0x24],
    &[0x48, 0x83, 0xec],
    &[0x48, 0x81, 0xec],
    &[0x40, 0x53],
    &[0x40, 0x55],
    &[0x40, 0x56],
    &[0x40, 0x57],
    &[0x55, 0x48, 0x8b, 0xec],
    &[0x55, 0x48, 0x89, 0xe5],
    &[0x48, 0x8b, 0xc4],
    &[0x4c, 0x8b, 0xdc],
];
const PRO32: &[&[u8]] = &[&[0x55, 0x8b, 0xec], &[0x55, 0x89, 0xe5], &[0x8b, 0xff, 0x55, 0x8b, 0xec]];

fn prologue(img: &Image, a: u64) -> bool {
    match img.arch {
        Arch::Aarch64 => img.read_u32(Addr(a)).is_some_and(|w| {
            w & 0xffc0_7fff == 0xa980_7bfd || w & 0xff80_03ff == 0xd100_03ff || w == 0xd503_233f
        }),
        // MSVC and clang pad between functions with int3 up to a 16-byte boundary: the first
        // non-int3 byte after such padding starts a function (only uncovered code is scanned).
        Arch::X86_64 => {
            PRO64.iter().any(|p| img.bytes_at(Addr(a)).starts_with(p))
                || (a & 15 == 0
                    && img.read(Addr(a.wrapping_sub(2)), 3).is_some_and(|b| b[0] == 0xcc && b[1] == 0xcc && b[2] != 0xcc))
        }
        Arch::X86 => PRO32.iter().any(|p| img.bytes_at(Addr(a)).starts_with(p)),
    }
}

fn gap_scan(img: &Image, man: &Manifest, results: &HashMap<u64, FnOut>) -> BTreeSet<u64> {
    let mut iv: Vec<(u64, u64)> =
        results.values().flat_map(|o| o.func.blocks.iter().map(|b| (b.start.0, b.end.0))).collect();
    iv.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in iv {
        match merged.last_mut() {
            Some(l) if s <= l.1 => l.1 = l.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    let align = if img.arch == Arch::Aarch64 { 4 } else { 16 };
    let mut out = BTreeSet::new();
    for s in img.exec_sections() {
        let end = s.vaddr.0 + s.data.len() as u64;
        let mut a = align_up(s.vaddr.0, align);
        let mut k = merged.partition_point(|m| m.1 <= a);
        while a < end {
            while k < merged.len() && merged[k].1 <= a {
                k += 1;
            }
            if k < merged.len() && merged[k].0 <= a {
                a = align_up(merged[k].1, align);
                continue;
            }
            if !man.is_data(a) && prologue(img, a) {
                out.insert(a);
            }
            a += align;
        }
    }
    out
}

/// Code addresses that analysis saw taken as values: `lea`/`adr` targets and code pointers in data.
#[derive(Debug, Default, Clone)]
pub struct AddrRefs {
    pub code: Vec<u64>,
    pub data: Vec<u64>,
}

/// Discover functions and build their CFGs.
pub fn analyze(img: &Image, man: &Manifest, opts: &Options) -> (Program, Stats) {
    let (p, st, _) = analyze_full(img, man, opts);
    (p, st)
}

/// [`analyze`] plus the address-taken references.
pub fn analyze_full(img: &Image, man: &Manifest, opts: &Options) -> (Program, Stats, AddrRefs) {
    let t0 = Instant::now();
    let seeds = seeds::collect_with(img, man, !opts.ignore_symbols);
    let data_ptrs: Vec<u64> = if opts.no_pointer_seeds { Vec::new() } else { seeds::data_pointers(img) };
    let can = |a: u64| img.is_exec(Addr(a)) && !man.is_data(a);
    let mut entries: HashSet<u64> = seeds.entries.iter().chain(opts.extra_entries.iter()).copied().filter(|&a| can(a)).collect();
    let mut noreturn: HashSet<u64> = man.noreturn.clone();
    let mut results: HashMap<u64, FnOut> = HashMap::new();
    let mut dirty: Vec<u64> = entries.iter().copied().collect();
    let mut gaps_done = !opts.scan_gaps;
    let mut st = Stats::default();
    st.fde_seeds = seeds.fde_seeds;
    let unwind = unwind_index(&seeds.ranges);

    loop {
        st.rounds += 1;
        let mut sorted: Vec<u64> = entries.iter().copied().collect();
        sorted.sort_unstable();
        let ctx = Ctx { img, man, entries: &entries, sorted: &sorted, noreturn: &noreturn, ranges: &seeds.ranges, unwind: &unwind };
        let outs: Vec<(u64, FnOut)> = dirty.par_iter().map(|&e| (e, analyze_fn(&ctx, e))).collect();
        st.analyses += outs.len();
        let mut new_e: BTreeSet<u64> = outs
            .iter()
            .flat_map(|(_, o)| o.new_entries.iter().copied())
            .filter(|e| !entries.contains(e))
            .collect();
        results.extend(outs);
        let old_nr = noreturn.clone();
        loop {
            let grow: Vec<u64> = results
                .iter()
                .filter(|(e, o)| !noreturn.contains(*e) && o.is_noreturn(&noreturn))
                .map(|(e, _)| *e)
                .collect();
            if grow.is_empty() {
                break;
            }
            noreturn.extend(grow);
        }
        if new_e.is_empty() && !opts.no_pointer_seeds {
            // Pointer seeds go last: only addresses no function covers once the rest converged.
            let cov = covered(&results);
            new_e = results
                .values()
                .flat_map(|o| o.code_refs.iter().copied())
                .chain(data_ptrs.iter().copied())
                .filter(|&a| can(a) && !entries.contains(&a) && !is_covered(&cov, a))
                .collect();
        }
        if new_e.is_empty() && !gaps_done {
            gaps_done = true;
            // A prologue-looking address inside an unwind range is code of that function.
            new_e = gap_scan(img, man, &results)
                .into_iter()
                .filter(|e| !entries.contains(e) && !unwind_interior(&unwind, *e))
                .collect();
        }
        let changed: HashSet<u64> = new_e.iter().copied().chain(noreturn.difference(&old_nr).copied()).collect();
        if changed.is_empty() || st.rounds >= MAX_ROUNDS {
            break;
        }
        let mut d: HashSet<u64> = new_e.iter().copied().collect();
        for (e, o) in &results {
            if o.refs.iter().any(|r| changed.contains(r)) {
                d.insert(*e);
            }
        }
        if !new_e.is_empty() {
            // Functions whose body runs over a new entry must stop there.
            let mut iv: Vec<(u64, u64, u64)> = results
                .iter()
                .flat_map(|(e, o)| o.func.blocks.iter().map(move |b| (b.start.0, b.end.0, *e)))
                .collect();
            iv.sort_unstable();
            for &ne in &new_e {
                let i = iv.partition_point(|x| x.0 <= ne);
                for x in iv[..i].iter().rev().take(4) {
                    if ne > x.0 && ne < x.1 || (ne == x.0 && x.2 != ne) {
                        d.insert(x.2);
                    }
                }
            }
        }
        entries.extend(new_e);
        dirty = d.into_iter().collect();
    }

    let mut refs = AddrRefs { code: results.values().flat_map(|o| o.code_refs.iter().copied()).collect(), data: data_ptrs };
    refs.code.sort_unstable();
    refs.code.dedup();
    let mut p = Program::new(img.arch, img.base, format!("recomp-cfg {}", env!("CARGO_PKG_VERSION")));
    for (e, o) in results {
        if o.func.blocks.is_empty() {
            continue;
        }
        st.bad_targets += o.bad_targets;
        let mut f = o.func;
        f.no_return = noreturn.contains(&e);
        f.name = seeds.names.get(&e).or_else(|| opts.names.get(&e)).cloned();
        p.functions.push(f);
    }
    p.sort();
    st.functions = p.functions.len();
    for f in &p.functions {
        st.blocks += f.blocks.len();
        st.jump_tables += f.jump_tables.len();
        st.no_return += f.no_return as usize;
        st.interior_entries += unwind_interior(&unwind, f.entry.0) as usize;
        for e in f.blocks.iter().flat_map(|b| &b.edges) {
            match e.kind {
                EdgeKind::IndirectJump => st.unresolved_indirect += 1,
                EdgeKind::TailCall => st.tail_calls += 1,
                _ => {}
            }
        }
    }
    st.elapsed = t0.elapsed();
    (p, st, refs)
}

/// Merged `[start, end)` intervals of every block of every function.
fn covered(results: &HashMap<u64, FnOut>) -> Vec<(u64, u64)> {
    let mut iv: Vec<(u64, u64)> =
        results.values().flat_map(|o| o.func.blocks.iter().map(|b| (b.start.0, b.end.0))).collect();
    iv.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in iv {
        match merged.last_mut() {
            Some(l) if s <= l.1 => l.1 = l.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    merged
}

fn is_covered(cov: &[(u64, u64)], a: u64) -> bool {
    let i = cov.partition_point(|m| m.1 <= a);
    i < cov.len() && cov[i].0 <= a
}
