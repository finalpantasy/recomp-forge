//! Match speed: 32 MiB image, 5,000 signatures (run with --nocapture to see the time).

use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use recomp_core::{Addr, Arch, Image};
use recomp_sigs::{match_image, Db, Sig};

#[test]
fn match_32_mib_5000_sigs() {
    let mut rng = StdRng::seed_from_u64(7);
    let size = 32usize << 20;
    let mut img = vec![0u8; size];
    rng.fill_bytes(&mut img);
    let n = 5000usize;
    let slot = size / n;
    let mut db = Db::new();
    let mut expect = Vec::new();
    for i in 0..n {
        let len = rng.gen_range(48..400usize);
        let mut bytes = vec![0u8; len];
        rng.fill_bytes(&mut bytes);
        let mut mask = vec![0xFFu8; len];
        for _ in 0..rng.gen_range(0..4) {
            let p = rng.gen_range(8..len - 4);
            for k in 0..4 {
                mask[p + k] = 0;
                bytes[p + k] = 0;
            }
        }
        let off = i * slot + rng.gen_range(0..slot - len);
        let mut linked = bytes.clone();
        for k in 0..len {
            if mask[k] == 0 {
                linked[k] = rng.gen();
            }
        }
        img[off..off + len].copy_from_slice(&linked);
        expect.push((0x1000_0000u64 + off as u64, format!("fn_{i}")));
        db.sigs.push(Sig { arch: Arch::X86_64, name: format!("fn_{i}"), aliases: vec![], bytes, mask, refs: vec![] });
    }
    let image = Image::from_raw(Arch::X86_64, Addr(0x1000_0000), img);
    let rep = match_image(&db, &image, None);
    eprintln!(
        "SPEED: 32 MiB, {} sigs, {} positions: {:.1} ms, {} matches",
        rep.stats.signatures, rep.stats.positions_scanned, rep.stats.millis, rep.matches.len()
    );
    assert_eq!(rep.matches.len(), n, "no misses, no false positives");
    for (m, (a, name)) in rep.matches.iter().zip(&expect) {
        assert_eq!((m.addr.0, &m.name), (*a, name));
    }
}
