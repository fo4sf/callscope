//! Recognizes destructors by what they do with `this`.
//!
//! A virtual destructor is called through a compiler-generated *deleting destructor*
//! `void* (this, unsigned flags)`: it destroys the object, frees it if bit 0 of `flags` is set and
//! returns `this`. That shape survives optimization, while the vtable store that also identifies a
//! destructor is often removed as dead.
//!
//! A hand-written virtual method with exactly this shape cannot be told apart.

use std::collections::{HashMap, HashSet};

use graph::CallGraph;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};
use pe64::Pe64;

/// Longest function examined. Destructors that inline the cleanup of many members get long.
const MAX_INSNS: usize = 4096;

/// What a function does with its `this` pointer.
#[derive(Debug, Default)]
pub(crate) struct ThisUse {
    /// Stores a vtable into the object `this` points to.
    pub installs_vtable: bool,
    /// Functions called directly with a pointer into that object as their own `this`.
    pub callees: Vec<u32>,
    /// Has the shape of a deleting destructor.
    pub is_deleting_dtor: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    /// `this` plus an offset.
    This(i64),
    /// The second argument.
    Flags,
    /// Bit 0 of the second argument.
    FlagBit,
    Vtable,
}

struct Tracker {
    regs: [Option<Value>; 16],
    stack: HashMap<i64, Value>,
    /// Offset of `rsp` from its value on entry.
    sp: i64,
}

impl Tracker {
    fn slot(&self, insn: &Instruction) -> Option<i64> {
        (insn.memory_base() == Register::RSP && insn.memory_index() == Register::None)
            .then(|| self.sp.wrapping_add(insn.memory_displacement64() as i64))
    }

    fn get(&self, reg: Register) -> Option<Value> {
        self.regs[gpr(reg)?]
    }

    fn set(&mut self, reg: Register, value: Option<Value>) {
        if let Some(r) = gpr(reg) {
            self.regs[r] = value;
        }
    }

    fn operand(&self, insn: &Instruction, i: u32) -> Option<Value> {
        match insn.op_kind(i) {
            OpKind::Register => self.get(insn.op_register(i)),
            OpKind::Memory => self.stack.get(&self.slot(insn)?).copied(),
            _ => None,
        }
    }
}

fn gpr(reg: Register) -> Option<usize> {
    let full = reg.full_register();
    full.is_gpr64().then(|| full.number())
}

/// Scan `func_rva` in address order, which is how compilers lay out destructors.
pub(crate) fn analyze(
    pe: &Pe64,
    graph: &CallGraph,
    func_rva: u32,
    is_vtable: impl Fn(u32) -> bool,
) -> ThisUse {
    let mut result = ThisUse::default();
    let Some(func) = graph.func(func_rva) else {
        return result;
    };
    let mut t = Tracker {
        regs: [None; 16],
        stack: HashMap::new(),
        sp: 0,
    };
    t.set(Register::RCX, Some(Value::This(0)));
    t.set(Register::RDX, Some(Value::Flags));

    // End of the code that a clear flag bit skips, and whether it calls something with `this`.
    let mut guarded_until: Option<u32> = None;
    let mut frees_this = false;
    let mut returns_this = false;
    let mut bit_tested = false;
    let mut insn = Instruction::default();
    let mut budget = MAX_INSNS;

    let entry = func.chunks.iter().filter(|c| c.contains(func_rva));
    for chunk in entry {
        let len = (chunk.end - func_rva) as usize;
        let Some(bytes) = pe.slice_rva(func_rva, len) else {
            return result;
        };
        let mut decoder =
            Decoder::with_ip(64, bytes, pe.rva_to_va(func_rva), DecoderOptions::NONE);
        while decoder.can_decode() && budget > 0 {
            budget -= 1;
            let rva = func_rva + decoder.position() as u32;
            decoder.decode_out(&mut insn);
            if guarded_until.is_some_and(|end| rva >= end) {
                guarded_until = None;
            }
            let tests_bit = std::mem::take(&mut bit_tested);
            match insn.flow_control() {
                FlowControl::Return => {
                    returns_this |= matches!(t.get(Register::RAX), Some(Value::This(_)));
                    continue;
                }
                FlowControl::ConditionalBranch if tests_bit => {
                    let target = pe.va_to_rva(insn.near_branch_target());
                    guarded_until = target.filter(|&target| target > rva);
                    continue;
                }
                FlowControl::Call | FlowControl::IndirectCall => {
                    let args = [Register::RCX, Register::RDX, Register::R8];
                    if guarded_until.is_some() {
                        frees_this |= args
                            .iter()
                            .any(|&arg| matches!(t.get(arg), Some(Value::This(_))));
                    } else if let (Some(Value::This(_)), Some(callee)) = (
                        t.get(Register::RCX),
                        pe.va_to_rva(insn.near_branch_target())
                            .filter(|_| insn.flow_control() == FlowControl::Call),
                    ) {
                        result.callees.push(callee);
                    }
                    for r in [0, 1, 2, 8, 9, 10, 11] {
                        t.regs[r] = None;
                    }
                    continue;
                }
                FlowControl::Next => {}
                _ => continue,
            }
            step(pe, &insn, &mut t, &mut result, &mut bit_tested, &is_vtable);
        }
    }
    result.is_deleting_dtor = frees_this && returns_this;
    result
}

fn step(
    pe: &Pe64,
    insn: &Instruction,
    t: &mut Tracker,
    result: &mut ThisUse,
    bit_tested: &mut bool,
    is_vtable: impl Fn(u32) -> bool,
) {
    let immediate = || insn.try_immediate(1).ok().map(|v| v as i64);
    let dst = insn.op_register(0);
    match insn.mnemonic() {
        Mnemonic::Test => {
            let value = t.operand(insn, 0);
            *bit_tested = match value {
                Some(Value::Flags) => immediate() == Some(1),
                Some(Value::FlagBit) => insn.op_kind(1) == OpKind::Register,
                _ => false,
            };
        }
        Mnemonic::Cmp => {
            *bit_tested = t.operand(insn, 0) == Some(Value::FlagBit) && immediate() == Some(0);
        }
        Mnemonic::Bt => {
            *bit_tested = t.operand(insn, 0) == Some(Value::Flags) && immediate() == Some(0);
        }
        Mnemonic::Push => {
            t.sp -= 8;
            match t.operand(insn, 0) {
                Some(value) => t.stack.insert(t.sp, value),
                None => t.stack.remove(&t.sp),
            };
        }
        Mnemonic::Pop => {
            let value = t.stack.get(&t.sp).copied();
            t.sp += 8;
            t.set(dst, value);
        }
        Mnemonic::Add | Mnemonic::Sub if insn.op_kind(0) == OpKind::Register => {
            let Some(delta) = immediate() else {
                return t.set(dst, None);
            };
            let delta = if insn.mnemonic() == Mnemonic::Add {
                delta
            } else {
                delta.wrapping_neg()
            };
            if dst == Register::RSP {
                t.sp = t.sp.wrapping_add(delta);
            } else {
                let value = match t.get(dst) {
                    Some(Value::This(offset)) => Some(Value::This(offset.wrapping_add(delta))),
                    _ => None,
                };
                t.set(dst, value);
            }
        }
        Mnemonic::And if insn.op_kind(0) == OpKind::Register => {
            let is_bit = t.get(dst) == Some(Value::Flags) && immediate() == Some(1);
            t.set(dst, is_bit.then_some(Value::FlagBit));
            *bit_tested = is_bit;
        }
        Mnemonic::Lea => {
            let value = if insn.is_ip_rel_memory_operand() {
                pe.va_to_rva(insn.ip_rel_memory_address())
                    .filter(|&rva| is_vtable(rva))
                    .map(|_| Value::Vtable)
            } else {
                match t.get(insn.memory_base()) {
                    Some(Value::This(offset)) if insn.memory_index() == Register::None => {
                        let disp = insn.memory_displacement64() as i64;
                        Some(Value::This(offset.wrapping_add(disp)))
                    }
                    _ => None,
                }
            };
            t.set(dst, value);
        }
        Mnemonic::Mov => {
            let value = t.operand(insn, 1);
            match insn.op_kind(0) {
                OpKind::Register => t.set(dst, value),
                OpKind::Memory => {
                    if let Some(slot) = t.slot(insn) {
                        match value {
                            Some(value) => t.stack.insert(slot, value),
                            None => t.stack.remove(&slot),
                        };
                    } else if value == Some(Value::Vtable)
                        && matches!(t.get(insn.memory_base()), Some(Value::This(_)))
                    {
                        result.installs_vtable = true;
                    }
                }
                _ => {}
            }
        }
        _ => {
            if insn.op_count() > 0 && insn.op_kind(0) == OpKind::Register {
                t.set(dst, None);
            }
        }
    }
}

/// All destructors reachable from the deleting destructors in `virtual_methods`: those functions
/// themselves and the complete-object, base and member destructors they call on parts of `this`.
pub(crate) fn find_destructors(
    pe: &Pe64,
    graph: &CallGraph,
    virtual_methods: &HashSet<u32>,
    is_vtable: impl Fn(u32) -> bool + Sync,
) -> Destructors {
    use rayon::prelude::*;
    let found: Vec<(u32, ThisUse)> = virtual_methods
        .par_iter()
        .map(|&rva| (rva, analyze(pe, graph, rva, &is_vtable)))
        .filter(|(_, u)| u.is_deleting_dtor || u.installs_vtable)
        .collect();
    let mut result = Destructors::default();
    let mut todo: Vec<u32> = Vec::new();
    for (rva, this_use) in found {
        if this_use.is_deleting_dtor {
            result.deleting.insert(rva);
            todo.extend(this_use.callees);
        } else {
            result.virtual_installers.insert(rva);
        }
    }
    let mut seen: HashSet<u32> = HashSet::new();
    while let Some(rva) = todo.pop() {
        if !seen.insert(rva) || virtual_methods.contains(&rva) {
            continue;
        }
        let this_use = analyze(pe, graph, rva, &is_vtable);
        if this_use.installs_vtable {
            result.called.insert(rva);
            todo.extend(this_use.callees);
        }
    }
    result
}

/// Functions proven to destroy the object passed as `this`.
#[derive(Debug, Default)]
pub(crate) struct Destructors {
    /// Deleting destructors, found in vtables.
    pub deleting: HashSet<u32>,
    /// Other virtual methods that change the vtable of their own object.
    pub virtual_installers: HashSet<u32>,
    /// Destructors that a destructor calls directly.
    pub called: HashSet<u32>,
}
