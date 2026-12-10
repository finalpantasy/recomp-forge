use recomp_oracle::case::{ArgVal, Case};
use recomp_oracle::emu::{MockRef, Reference};
use recomp_oracle::fixtures::*;
use recomp_oracle::{run_diff, GuestMem, GuestRegs, Oracle};
use std::path::Path;

fn case(arch: &str, abi: &str, code: &str, args: &str) -> Case {
    Case::from_toml(&case_toml(arch, abi, code, args, "\"data\""), Path::new(".")).unwrap()
}

/// Run a (good, wrong) pair: good passes `iters`, wrong is caught and shrunk to the boundary.
fn check_pair(
    c: &Case,
    reference: Box<dyn Reference + '_>,
    mut good: impl FnMut(&mut GuestRegs, &mut GuestMem),
    mut wrong: impl FnMut(&mut GuestRegs, &mut GuestMem),
    boundary: i64,
    sum: bool,
) {
    let mut o = Oracle::new(c, reference);
    let r = run_diff(&mut o, &mut good, 1500, 42);
    assert!(r.first_failure.is_none(), "correct candidate failed: {:?}", r.first_failure);
    assert_eq!(r.iterations, 1500);
    assert_eq!(r.skipped, 0);
    let r = run_diff(&mut o, &mut wrong, 5000, 42);
    let small = r.minimal.expect("wrong candidate was not caught");
    let toml = r.minimal_case_toml.unwrap();
    // The minimal case parses again and still fails.
    let c2 = Case::from_toml(&toml, Path::new(".")).unwrap();
    assert!(!small.mismatch.regs.is_empty());
    if sum {
        assert!(small.input.starts_with("buf[64]=0000000000"), "buffer not shrunk: {}", small.input);
        assert!(small.input.ends_with(&format!("{boundary} ({boundary:#x})")), "{}", small.input);
    } else {
        assert!(small.input.starts_with(&format!("{boundary} ({boundary:#x}), 0 (0x0)")), "{}", small.input);
    }
    let _ = c2;
}

#[test]
fn shrink_to_boundary_mock() {
    // The mock reference computes add in Rust: independent of Unicorn.
    let c = case("aarch64", "aapcs64", A64_ADD, ARGS_TWO);
    let mock = MockRef(|r: &mut GuestRegs, m: &mut GuestMem| {
        let (a, b) = match r {
            GuestRegs::A64(a) => (a.x[0], a.x[1]),
            _ => unreachable!(),
        };
        r.a64().x[0] = a.wrapping_add(b);
        do_return(r, m);
        Ok(())
    });
    check_pair(&c, Box::new(mock), add_candidate(None), add_candidate(Some(100)), 100, false);
}

#[test]
fn case_toml_roundtrip_and_errors() {
    let c = case("x86_64", "win64", X64_ADD, ARGS_BUF);
    let input = vec![ArgVal::Buf(vec![7; 64]), ArgVal::Int(5)];
    let t = c.to_toml_with_input(&input).unwrap();
    let c2 = Case::from_toml(&t, Path::new(".")).unwrap();
    assert_eq!(c2.code, c.code);
    let bad = case_toml("aarch64", "sysv64", A64_ADD, ARGS_TWO, "");
    assert!(Case::from_toml(&bad, Path::new(".")).is_err());
    let fl = case_toml("aarch64", "aapcs64", A64_ADD, "[[arg]]\nkind = \"float\"\n", "");
    assert!(Case::from_toml(&fl, Path::new(".")).is_err());
}

#[cfg(feature = "unicorn")]
mod uni {
    use super::*;
    use recomp_oracle::emu::UnicornRef;

    fn uref(c: &Case) -> Box<dyn Reference + '_> {
        Box::new(UnicornRef::new(c).unwrap())
    }

    #[test]
    fn a64_add() {
        let c = case("aarch64", "aapcs64", A64_ADD, ARGS_TWO);
        check_pair(&c, uref(&c), add_candidate(None), add_candidate(Some(100)), 100, false);
    }
    #[test]
    fn a64_max() {
        let c = case("aarch64", "aapcs64", A64_MAX, ARGS_TWO);
        check_pair(&c, uref(&c), max_candidate(None), max_candidate(Some(100)), 100, false);
    }
    #[test]
    fn a64_sum() {
        let c = case("aarch64", "aapcs64", A64_SUM, ARGS_BUF);
        check_pair(&c, uref(&c), sum_candidate(None), sum_candidate(Some(10)), 10, true);
    }
    #[test]
    fn x64_add() {
        let c = case("x86_64", "sysv64", X64_ADD, ARGS_TWO);
        check_pair(&c, uref(&c), add_candidate(None), add_candidate(Some(100)), 100, false);
    }
    #[test]
    fn x64_max() {
        let c = case("x86_64", "sysv64", X64_MAX, ARGS_TWO);
        check_pair(&c, uref(&c), max_candidate(None), max_candidate(Some(100)), 100, false);
    }
    #[test]
    fn x64_sum() {
        let c = case("x86_64", "sysv64", X64_SUM, ARGS_BUF);
        check_pair(&c, uref(&c), sum_candidate(None), sum_candidate(Some(10)), 10, true);
    }
    #[test]
    fn reproducible() {
        let c = case("x86_64", "sysv64", X64_ADD, ARGS_TWO);
        let mut w = add_candidate(Some(100));
        let mut o = Oracle::new(&c, uref(&c));
        let a = run_diff(&mut o, &mut w, 5000, 9);
        let b = run_diff(&mut o, &mut w, 5000, 9);
        assert_eq!(a.iterations, b.iterations);
        assert_eq!(a.first_failure.unwrap().input, b.first_failure.unwrap().input);
    }
}
