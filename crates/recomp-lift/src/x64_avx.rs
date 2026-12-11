//! AVX moves for the x86-64 frontend: VMOVDQA/VMOVDQU/VMOVAPS/VMOVUPS/VMOVAPD/VMOVUPD/VLDDQU,
//! the non-temporal VMOVNTDQ/VMOVNTDQA/VMOVNTPS/VMOVNTPD (xmm or ymm, register or memory
//! forms) and VZEROUPPER/VZEROALL. Semantics from the Intel SDM vol. 1 ch. 14 and vol. 2.
//!
//! The upper 128 bits of ymm<n> live in the IR registers [`YMMH0`]` + 2n` and `+ 2n + 1`
//! (`GuestRegsX64.ymmh[n]`). A VEX.128 write to xmm<n> zeroes them; legacy SSE writes leave
//! them alone (the SSE code does not touch them). Non-temporal hints are dropped: a store is a
//! plain store.
use super::*;
use iced_x86::EncodingKind;

impl Xb {
    /// `Some(Some(()))` handled, `Some(None)` an AVX form this module claims but cannot lift,
    /// `None` not an AVX instruction handled here.
    pub(super) fn lift_avx(&mut self, ins: &Instruction) -> Option<Option<()>> {
        use Mnemonic as M;
        let mn = ins.mnemonic();
        match mn {
            M::Vzeroupper | M::Vzeroall => {
                for n in 0..16 {
                    if mn == M::Vzeroall {
                        self.xset_zero(n);
                    }
                    self.wr(yhreg(n, false), Val::C(0));
                    self.wr(yhreg(n, true), Val::C(0));
                }
                Some(Some(()))
            }
            M::Vmovdqa | M::Vmovdqu | M::Vmovaps | M::Vmovups | M::Vmovapd | M::Vmovupd
            | M::Vlddqu | M::Vmovntdq | M::Vmovntdqa | M::Vmovntps | M::Vmovntpd => {
                Some(self.avx_move(ins))
            }
            _ => None,
        }
    }

    fn xset_zero(&mut self, n: u32) {
        self.wr(xreg(n, false), Val::C(0));
        self.wr(xreg(n, true), Val::C(0));
    }

    /// Width in bytes (16 or 32) and register number of a vector register operand.
    fn vreg_of(ins: &Instruction, i: u32) -> Option<(u32, u32)> {
        let r = ins.op_register(i);
        let n = r.number() as u32;
        if n >= 16 {
            return None;
        }
        if r.is_ymm() {
            Some((32, n))
        } else if r.is_xmm() {
            Some((16, n))
        } else {
            None
        }
    }

    /// Four 64-bit pieces of ymm<n> (bits 63..0 first).
    fn yget(&mut self, n: u32) -> [Val; 4] {
        [
            self.rd(xreg(n, false)),
            self.rd(xreg(n, true)),
            self.rd(yhreg(n, false)),
            self.rd(yhreg(n, true)),
        ]
    }

    fn avx_move(&mut self, ins: &Instruction) -> Option<()> {
        if ins.op_count() != 2 || ins.encoding() != EncodingKind::VEX || ins.has_op_mask() {
            return None;
        }
        let (dst_mem, src_mem) = (
            ins.op_kind(0) == OpKind::Memory,
            ins.op_kind(1) == OpKind::Memory,
        );
        if dst_mem && src_mem {
            return None;
        }
        let v: [Val; 4];
        let width;
        if src_mem {
            let (w, _) = Self::vreg_of(ins, 0)?;
            width = w;
            let a = self.ea(ins)?;
            if ins.memory_size().size() as u32 != w {
                return None;
            }
            let mut l = [Val::C(0); 4];
            for k in 0..(w / 8) as usize {
                let ak = if k == 0 { a } else { self.add(a, Val::C(8 * k as u64)) };
                l[k] = self.load(ak, 8);
            }
            v = l;
        } else {
            let (w, n) = Self::vreg_of(ins, 1)?;
            width = w;
            v = self.yget(n);
        }
        if dst_mem {
            let a = self.ea(ins)?;
            if ins.memory_size().size() as u32 != width {
                return None;
            }
            for k in 0..(width / 8) as usize {
                let ak = if k == 0 { a } else { self.add(a, Val::C(8 * k as u64)) };
                self.store(ak, v[k], 8);
            }
        } else {
            let (_, n) = Self::vreg_of(ins, 0)?;
            self.wr(xreg(n, false), v[0]);
            self.wr(xreg(n, true), v[1]);
            // VEX.128 zeroes bits 255..128; the 256-bit form writes them.
            self.wr(yhreg(n, false), if width == 32 { v[2] } else { Val::C(0) });
            self.wr(yhreg(n, true), if width == 32 { v[3] } else { Val::C(0) });
        }
        Some(())
    }
}
