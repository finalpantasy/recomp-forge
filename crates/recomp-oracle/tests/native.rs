//! The native-hardware reference: agrees with Unicorn on integer code, follows the hardware SSE NaN
//! rule, and turns faults into errors. One test function: the regions live at fixed host addresses,
//! so only one `NativeRef` may exist at a time.
#![cfg(all(windows, target_arch = "x86_64"))]
use recomp_oracle::case::{ArgVal, Case};
use recomp_oracle::emu::{Reference, UnicornRef};
use recomp_oracle::fixtures::*;
use recomp_oracle::{run_diff, GuestMem, GuestRegs, NativeRef, Oracle};
use std::path::Path;

fn case(abi: &str, code: &str, args: &str) -> Case {
    Case::from_toml(&case_toml("x86_64", abi, code, args, "\"data\""), Path::new(".")).unwrap()
}

fn run_once(c: &Case, r: &mut dyn Reference, input: &Vec<ArgVal>) -> Result<GuestRegs, String> {
    let mut img = c.build_image(input);
    let mut regs = c.build_regs(input, &mut img);
    let mut mem = GuestMem { base: img.as_mut_ptr(), guest_base: c.span_base, size: c.span_size };
    r.run(&mut regs, &mut mem)?;
    Ok(regs)
}

#[test]
fn native_reference() {
    // 1. Native vs Unicorn on the integer fixtures, as a reference-vs-reference diff.
    for (name, code, args) in [("add", X64_ADD, ARGS_TWO), ("max", X64_MAX, ARGS_TWO), ("sum", X64_SUM, ARGS_BUF)] {
        let c = case("sysv64", code, args);
        let mut native = NativeRef::new(&c).expect("native ref");
        let mut o = Oracle::new(&c, Box::new(UnicornRef::new(&c).unwrap()));
        let mut cand = |r: &mut GuestRegs, m: &mut GuestMem| native.run(r, m).expect("native run");
        let rep = run_diff(&mut o, &mut cand, 1500, 3);
        assert!(rep.first_failure.is_none(), "{name}: native differs from Unicorn: {:?}", rep.first_failure);
        assert_eq!((rep.iterations, rep.skipped), (1500, 0), "{name}");
    }

    // 2. Faults are errors, not crashes; the reference stays usable afterwards.
    let fz = "[[arg]]\nkind = \"int\"\nvalue = 1\n";
    for (name, code) in [("access violation", "488b042500000000 c3"), ("divide by zero", "31c9 f7f1 c3"), ("int3", "cc c3")] {
        let c = case("win64", code, fz);
        let mut native = NativeRef::new(&c).unwrap();
        let input = vec![ArgVal::Int(1)];
        let e = run_once(&c, &mut native, &input).expect_err(name);
        assert!(e.contains("native fault"), "{name}: {e}");
    }
    let c = case("win64", "4889c8 c3", fz); // mov rax,rcx ; ret
    let mut native = NativeRef::new(&c).unwrap();
    let r = run_once(&c, &mut native, &vec![ArgVal::Int(77)]).unwrap();
    let GuestRegs::X64(r) = r else { panic!() };
    assert_eq!((r.rax, r.rip), (77, recomp_oracle::case::SENTINEL));
    drop(native);

    // 3. SSE NaN rule: addss xmm0, xmm1 with two quiet NaNs returns the first operand on hardware.
    let two_f = "[[arg]]\nkind = \"float\"\n[[arg]]\nkind = \"float\"\n";
    let c = case("win64", "f30f58c1 c3", two_f);
    let mut native = NativeRef::new(&c).unwrap();
    let r = run_once(&c, &mut native, &vec![ArgVal::Float(0x7fc0_0001), ArgVal::Float(0x7fc0_0002)]).unwrap();
    let GuestRegs::X64(r) = r else { panic!() };
    assert_eq!(u32::from_le_bytes(r.xmm[0][..4].try_into().unwrap()), 0x7fc0_0001, "hardware returns the first NaN");
    drop(native);

    // 4. A taken address is refused with a clear error.
    let c = case("win64", "c3", fz);
    let first = NativeRef::new(&c).unwrap();
    let e = NativeRef::new(&c).err().expect("second map must fail");
    assert!(e.contains("taken"), "{e}");
    drop(first);
}
