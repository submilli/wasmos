//! What `form` says an instruction computes is what the executor computes.
//!
//! `form_eval::eval` is a second reading of a `Form`, written from its documentation alone,
//! on the registers as numbers. Random words of the unit run both ways from random registers.

use super::form::{form, Compiled, Form};
use super::form_eval::{eval, eval_memory};
use super::tests::{Ram, Random};
use super::{execute, Vregs};

const KINDS: usize = 27;

#[test]
fn forms_compute_what_the_executor_does() {
    let mut random = Random(7);
    let mut described = 0_u32;
    let mut seen = std::collections::BTreeSet::new();
    for round in 0..900_000_u32 {
        let bits = random.next() as u32;
        let word = match round % 3 {
            0 => (bits & 0x7fff_ffff) | 0x0e00_0000,
            1 => (bits & 0x41ff_ffff) | 0x0c00_0000,
            // Two-register misc and across forms (`fcvtl`, `fcvtn`, `fmaxv`, `faddp` scalar,
            // `uaddlp`, `sqxtn`, `clz`, `cls`, `rbit`).
            _ => (bits & 0x70c7_ffff) | 0x0e20_0800,
        };
        let Some(compiled) = form(word) else {
            assert!(round % 3 != 1 || super::operands(word).is_none(), "uncompiled structure transfer {word:#010x}");
            continue;
        };
        described += 1;
        seen.insert(kind(&compiled.form));
        let mut regs = Vregs::new();
        for reg in 0..32 {
            regs.set(reg, edge_or_random(&mut random, round));
        }
        let x = 0x1000 | (random.next() & 0x3f);
        let mut want = regs.clone();
        let mut ram = Ram([0; 256]);
        for (i, byte) in ram.0.iter_mut().enumerate() {
            *byte = (random.next() as u8) ^ (i as u8);
        }
        let mut want_ram = Ram(ram.0);
        let general = execute(word, &mut want, x, &mut want_ram);
        assert!(general.is_ok(), "{word:#010x}: {general:?}");
        if matches!(compiled.form, Form::Load(_) | Form::Store(_)) {
            let transfer = match compiled.form {
                Form::Load(t) | Form::Store(t) => t,
                _ => continue,
            };
            assert_eq!(u64::from(transfer.bytes()), super::transfer_bytes(word), "{word:#010x} {compiled:?}");
            let got = eval_memory(&compiled, &regs, &mut ram, x);
            assert_eq!(got, want, "{word:#010x} {compiled:?}");
            assert_eq!(ram.0, want_ram.0, "{word:#010x} {compiled:?}");
            continue;
        }
        let Some((got, value)) = eval(&compiled, &regs, x) else { continue };
        assert_eq!(got, want, "{word:#010x} {compiled:?}");
        assert_eq!(Ok(value), general, "{word:#010x} {compiled:?}");
    }
    assert!(described > 50_000, "{described}");
    // Every form, and every way of moving memory, came up.
    assert_eq!(seen.len(), KINDS, "{seen:?}");
}

/// Edge-case floating-point and integer bit patterns mixed with random lanes so NaNs,
/// signed zeros, infinities, ties, saturation boundaries and extreme shift counts are hit.
fn edge_or_random(random: &mut Random, round: u32) -> u128 {
    const F32_EDGES: &[u32] = &[
        0x0000_0000, 0x8000_0000, 0x3f80_0000, 0xbf80_0000, 0x3fc0_0000, 0xbfc0_0000,
        0x4020_0000, 0xc020_0000, 0x7f80_0000, 0xff80_0000, 0x7fc0_0001, 0xffc0_0002,
        0x7f80_0001, 0xff80_0001, 0x4f00_0000, 0xcf00_0000, 0x4f80_0000, 0x0000_0001,
    ];
    const F64_EDGES: &[u64] = &[
        0x0000_0000_0000_0000, 0x8000_0000_0000_0000, 0x3ff0_0000_0000_0000, 0xbff0_0000_0000_0000,
        0x3ff8_0000_0000_0000, 0xbff8_0000_0000_0000, 0x4004_0000_0000_0000, 0xc004_0000_0000_0000,
        0x7ff0_0000_0000_0000, 0xfff0_0000_0000_0000, 0x7ff8_0000_0000_0001, 0xfff8_0000_0000_0002,
        0x7ff0_0000_0000_0001, 0xfff0_0000_0000_0001, 0x43e0_0000_0000_0000, 0xc3e0_0000_0000_0000,
        0x43f0_0000_0000_0000, 0x0000_0000_0000_0001,
    ];
    const BYTE_EDGES: &[u8] = &[0, 1, 2, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 192, 240, 248, 254, 255];
    match round & 7 {
        0 => (0..4_u32).fold(0_u128, |v, i| {
            v | (u128::from(F32_EDGES[(random.next() as usize) % F32_EDGES.len()]) << (32 * i))
        }),
        1 => (0..2_u32).fold(0_u128, |v, i| {
            v | (u128::from(F64_EDGES[(random.next() as usize) % F64_EDGES.len()]) << (64 * i))
        }),
        2 => u128::from_le_bytes(core::array::from_fn(|_| BYTE_EDGES[(random.next() as usize) % BYTE_EDGES.len()])),
        _ => u128::from(random.next()) << 64 | u128::from(random.next()),
    }
}

/// The form's variant, and a transfer's.
fn kind(form: &Form) -> String {
    let name = format!("{form:?}");
    let cut = name.find([' ', '(', '{']).unwrap_or(name.len());
    match form {
        Form::Load(t) | Form::Store(t) => {
            let t = format!("{t:?}");
            format!("{} {}", &name[..cut], &t[..t.find(' ').unwrap_or(t.len())])
        }
        _ => name[..cut].to_string(),
    }
}

#[test]
fn a_shuffle_names_its_sources_and_where_bytes_come_from() {
    // `zip1 v0.16b, v1.16b, v2.16b`: bytes of `v1` and `v2` in turn.
    let shuffle = |word| match form(word) {
        Some(Compiled { form: Form::Shuffle { a, b, mask }, .. }) => Some((a, b, mask)),
        _ => None,
    };
    let (a, b, mask) = shuffle(0x4e02_3820).unwrap_or_default();
    assert_eq!((a, b), (1, 2));
    assert_eq!(&mask[..4], &[0, 16, 1, 17]);
    // `ext v0.8b, v1.8b, v2.8b, #3`: the upper half is cleared.
    let (_, _, mask) = shuffle(0x2e02_1820).unwrap_or_default();
    assert_eq!(mask.len(), 16);
    assert_eq!(&mask[..8], &[3, 4, 5, 6, 7, 16, 17, 18]);
    assert!(mask[8..].iter().all(|&at| at >= 32));
}
