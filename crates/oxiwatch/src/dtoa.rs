//! Doubles as Zeek's JSON log writer prints them (observed with Zeek 9.0.2 on tens of thousands
//! of values): the digits of the Grisu2 algorithm (Florian Loitsch, "Printing Floating-Point
//! Numbers Quickly and Accurately with Integers", PLDI 2010), which are the shortest digits that
//! read back as the same double in most cases but one digit longer, or ending in a different last
//! digit, in about one case in a hundred; then the layout `300.0`, `12.34`, `0.000001`,
//! `9.5367431640625e-7`, `1e21`, `1.2345678901234569e23`.

use std::fmt::Write as _;

const HIDDEN: u64 = 1 << 52;

/// A number `f * 2^e` with a 64-bit significand.
#[derive(Clone, Copy)]
struct Fp {
    f: u64,
    e: i32,
}

impl Fp {
    fn of(d: f64) -> Fp {
        let bits = d.to_bits();
        let biased = i32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
        let significand = bits & (HIDDEN - 1);
        if biased == 0 {
            Fp {
                f: significand,
                e: -1074,
            }
        } else {
            Fp {
                f: significand + HIDDEN,
                e: biased - 1075,
            }
        }
    }

    /// The product, its significand rounded to 64 bits.
    fn mul(self, o: Fp) -> Fp {
        let p = u128::from(self.f) * u128::from(o.f);
        Fp {
            f: (p >> 64) as u64 + ((p >> 63) & 1) as u64,
            e: self.e + o.e + 64,
        }
    }

    fn normalize(self) -> Fp {
        let s = self.f.leading_zeros();
        Fp {
            f: self.f << s,
            e: self.e - i32::try_from(s).unwrap_or(0),
        }
    }

    /// The two halfway points to the neighbouring doubles, with the exponent of the upper one.
    fn boundaries(self) -> (Fp, Fp) {
        let mut plus = Fp {
            f: (self.f << 1) + 1,
            e: self.e - 1,
        };
        while plus.f & (HIDDEN << 1) == 0 {
            plus.f <<= 1;
            plus.e -= 1;
        }
        plus.f <<= 10;
        plus.e -= 10;
        let mut minus = if self.f == HIDDEN {
            Fp {
                f: (self.f << 2) - 1,
                e: self.e - 2,
            }
        } else {
            Fp {
                f: (self.f << 1) - 1,
                e: self.e - 1,
            }
        };
        minus.f <<= u32::try_from(minus.e - plus.e).unwrap_or(0);
        minus.e = plus.e;
        (minus, plus)
    }
}

/// 10^k for k = -348, -340, ..., 340: 64-bit significands rounded to nearest, and their binary
/// exponents (generated with exact rational arithmetic).
const POWERS: [(u64, i32); 87] = [
    (0xfa8f_d5a0_081c_0288, -1220),
    (0xbaae_e17f_a23e_bf76, -1193),
    (0x8b16_fb20_3055_ac76, -1166),
    (0xcf42_894a_5dce_35ea, -1140),
    (0x9a6b_b0aa_5565_3b2d, -1113),
    (0xe61a_cf03_3d1a_45df, -1087),
    (0xab70_fe17_c79a_c6ca, -1060),
    (0xff77_b1fc_bebc_dc4f, -1034),
    (0xbe56_91ef_416b_d60c, -1007),
    (0x8dd0_1fad_907f_fc3c, -980),
    (0xd351_5c28_3155_9a83, -954),
    (0x9d71_ac8f_ada6_c9b5, -927),
    (0xea9c_2277_23ee_8bcb, -901),
    (0xaecc_4991_4078_536d, -874),
    (0x823c_1279_5db6_ce57, -847),
    (0xc210_9436_4dfb_5637, -821),
    (0x9096_ea6f_3848_984f, -794),
    (0xd774_85cb_2582_3ac7, -768),
    (0xa086_cfcd_97bf_97f4, -741),
    (0xef34_0a98_172a_ace5, -715),
    (0xb238_67fb_2a35_b28e, -688),
    (0x84c8_d4df_d2c6_3f3b, -661),
    (0xc5dd_4427_1ad3_cdba, -635),
    (0x936b_9fce_bb25_c996, -608),
    (0xdbac_6c24_7d62_a584, -582),
    (0xa3ab_6658_0d5f_daf6, -555),
    (0xf3e2_f893_dec3_f126, -529),
    (0xb5b5_ada8_aaff_80b8, -502),
    (0x8762_5f05_6c7c_4a8b, -475),
    (0xc9bc_ff60_34c1_3053, -449),
    (0x964e_858c_91ba_2655, -422),
    (0xdff9_7724_7029_7ebd, -396),
    (0xa6df_bd9f_b8e5_b88f, -369),
    (0xf8a9_5fcf_8874_7d94, -343),
    (0xb944_7093_8fa8_9bcf, -316),
    (0x8a08_f0f8_bf0f_156b, -289),
    (0xcdb0_2555_6531_31b6, -263),
    (0x993f_e2c6_d07b_7fac, -236),
    (0xe45c_10c4_2a2b_3b06, -210),
    (0xaa24_2499_6973_92d3, -183),
    (0xfd87_b5f2_8300_ca0e, -157),
    (0xbce5_0864_9211_1aeb, -130),
    (0x8cbc_cc09_6f50_88cc, -103),
    (0xd1b7_1758_e219_652c, -77),
    (0x9c40_0000_0000_0000, -50),
    (0xe8d4_a510_0000_0000, -24),
    (0xad78_ebc5_ac62_0000, 3),
    (0x813f_3978_f894_0984, 30),
    (0xc097_ce7b_c907_15b3, 56),
    (0x8f7e_32ce_7bea_5c70, 83),
    (0xd5d2_38a4_abe9_8068, 109),
    (0x9f4f_2726_179a_2245, 136),
    (0xed63_a231_d4c4_fb27, 162),
    (0xb0de_6538_8cc8_ada8, 189),
    (0x83c7_088e_1aab_65db, 216),
    (0xc45d_1df9_4271_1d9a, 242),
    (0x924d_692c_a61b_e758, 269),
    (0xda01_ee64_1a70_8dea, 295),
    (0xa26d_a399_9aef_774a, 322),
    (0xf209_787b_b47d_6b85, 348),
    (0xb454_e4a1_79dd_1877, 375),
    (0x865b_8692_5b9b_c5c2, 402),
    (0xc835_53c5_c896_5d3d, 428),
    (0x952a_b45c_fa97_a0b3, 455),
    (0xde46_9fbd_99a0_5fe3, 481),
    (0xa59b_c234_db39_8c25, 508),
    (0xf6c6_9a72_a398_9f5c, 534),
    (0xb7dc_bf53_54e9_bece, 561),
    (0x88fc_f317_f222_41e2, 588),
    (0xcc20_ce9b_d35c_78a5, 614),
    (0x9816_5af3_7b21_53df, 641),
    (0xe2a0_b5dc_971f_303a, 667),
    (0xa8d9_d153_5ce3_b396, 694),
    (0xfb9b_7cd9_a4a7_443c, 720),
    (0xbb76_4c4c_a7a4_4410, 747),
    (0x8bab_8eef_b640_9c1a, 774),
    (0xd01f_ef10_a657_842c, 800),
    (0x9b10_a4e5_e991_3129, 827),
    (0xe710_9bfb_a19c_0c9d, 853),
    (0xac28_20d9_623b_f429, 880),
    (0x8044_4b5e_7aa7_cf85, 907),
    (0xbf21_e440_03ac_dd2d, 933),
    (0x8e67_9c2f_5e44_ff8f, 960),
    (0xd433_179d_9c8c_b841, 986),
    (0x9e19_db92_b4e3_1ba9, 1013),
    (0xeb96_bf6e_badf_77d9, 1039),
    (0xaf87_023b_9bf0_ee6b, 1066),
];

fn pow10(i: i32) -> u64 {
    usize::try_from(i)
        .ok()
        .and_then(|i| 10u64.checked_pow(u32::try_from(i).ok()?))
        .unwrap_or(0)
}

/// A cached power of ten `10^-k` that brings `2^e` into the range Grisu2 works in, and `k`.
fn cached_power(e: i32) -> (Fp, i32) {
    let dk = f64::from(-61 - e) * 0.301_029_995_663_981_14 + 347.0;
    let mut k = dk as i32;
    if dk - f64::from(k) > 0.0 {
        k += 1;
    }
    let index = (k >> 3) + 1;
    let (f, e) = usize::try_from(index)
        .ok()
        .and_then(|i| POWERS.get(i).copied())
        .unwrap_or((1 << 63, -63));
    (Fp { f, e }, -(-348 + index * 8))
}

fn digits10(n: u32) -> i32 {
    let mut d = 1;
    let mut limit = 10u64;
    while u64::from(n) >= limit && d < 10 {
        d += 1;
        limit *= 10;
    }
    d
}

fn round(buf: &mut [u8], delta: u64, mut rest: u64, ten_kappa: u64, wp_w: u64) {
    while rest < wp_w
        && delta - rest >= ten_kappa
        && (rest.wrapping_add(ten_kappa) < wp_w
            || wp_w - rest > rest.wrapping_add(ten_kappa).wrapping_sub(wp_w))
    {
        if let Some(last) = buf.last_mut() {
            *last -= 1;
        }
        rest = rest.wrapping_add(ten_kappa);
    }
}

fn digit_gen(w: Fp, mp: Fp, mut delta: u64, k: &mut i32) -> Vec<u8> {
    let shift = u32::try_from(-mp.e).unwrap_or(0);
    let one = 1u64 << shift;
    let wp_w = mp.f - w.f;
    let mut p1 = u32::try_from(mp.f >> shift).unwrap_or(u32::MAX);
    let mut p2 = mp.f & (one - 1);
    let mut kappa = digits10(p1);
    let mut buf = Vec::with_capacity(20);
    while kappa > 0 {
        let div = u32::try_from(pow10(kappa - 1)).unwrap_or(1);
        let d = p1 / div;
        p1 %= div;
        if d != 0 || !buf.is_empty() {
            buf.push(b'0' + d as u8);
        }
        kappa -= 1;
        let rest = (u64::from(p1) << shift) + p2;
        if rest <= delta {
            *k += kappa;
            round(&mut buf, delta, rest, pow10(kappa) << shift, wp_w);
            return buf;
        }
    }
    loop {
        p2 *= 10;
        delta = delta.wrapping_mul(10);
        let d = (p2 >> shift) as u8;
        if d != 0 || !buf.is_empty() {
            buf.push(b'0' + d);
        }
        p2 &= one - 1;
        kappa -= 1;
        if p2 < delta {
            *k += kappa;
            round(&mut buf, delta, p2, one, wp_w.wrapping_mul(pow10(-kappa)));
            return buf;
        }
    }
}

/// Appends `v` as Zeek's JSON writer prints a double (`null` for a value that is not finite).
pub(crate) fn push(out: &mut String, v: f64) {
    if !v.is_finite() {
        out.push_str("null");
        return;
    }
    if v.is_sign_negative() {
        out.push('-');
    }
    let v = v.abs();
    if v == 0.0 {
        out.push_str("0.0");
        return;
    }
    let fp = Fp::of(v);
    let (minus, plus) = fp.boundaries();
    let (c, mut k) = cached_power(plus.e);
    let w = fp.normalize().mul(c);
    let mut wp = plus.mul(c);
    let mut wm = minus.mul(c);
    wm.f += 1;
    wp.f -= 1;
    let digits = digit_gen(w, wp, wp.f - wm.f, &mut k);
    layout(out, &digits, k);
}

/// Places the decimal point (or an exponent) for `digits * 10^k`.
fn layout(out: &mut String, digits: &[u8], k: i32) {
    let text = std::str::from_utf8(digits).unwrap_or("0");
    let len = i32::try_from(digits.len()).unwrap_or(0);
    let kk = len + k;
    let zeros = |n: i32| "0".repeat(usize::try_from(n).unwrap_or(0));
    if (0..).contains(&k) && kk <= 21 {
        let _ = write!(out, "{text}{}.0", zeros(k));
    } else if 0 < kk && kk <= 21 {
        let (int, frac) = text.split_at(usize::try_from(kk).unwrap_or(0));
        let _ = write!(out, "{int}.{frac}");
    } else if -6 < kk && kk <= 0 {
        let _ = write!(out, "0.{}{text}", zeros(-kk));
    } else if kk < -324 {
        out.push_str("0.0");
    } else {
        let (first, rest) = text.split_at(1);
        if rest.is_empty() {
            let _ = write!(out, "{first}e{}", kk - 1);
        } else {
            let _ = write!(out, "{first}.{rest}e{}", kk - 1);
        }
    }
}

#[cfg(test)]
mod tests {
    fn json(v: f64) -> String {
        let mut s = String::new();
        super::push(&mut s, v);
        s
    }

    #[test]
    fn layouts() {
        for (v, want) in [
            (300.0, "300.0"),
            (0.1, "0.1"),
            (1_797_748_113.0, "1797748113.0"),
            (1_797_748_113.374_405, "1797748113.374405"),
            (9.536_743_164_062_5e-7, "9.5367431640625e-7"),
            (0.000_001, "0.000001"),
            (1e-7, "1e-7"),
            (1e21, "1e21"),
            (1e22, "1e22"),
            (1.5e-10, "1.5e-10"),
            (123_456_789_012_345_678_901_234.0, "1.2345678901234569e23"),
            (5e-324, "5e-324"),
            (-0.5, "-0.5"),
            (0.0, "0.0"),
            (-1.5, "-1.5"),
        ] {
            assert_eq!(json(v), want, "{v:e}");
        }
    }

    /// Values printed by Zeek 9.0.2 (`print to_json(<double>)`), many of them where Grisu2's
    /// digits are not the shortest ones: `tests/data/zeek_doubles.txt` holds the double's bits in
    /// hexadecimal and Zeek's text.
    #[test]
    fn same_digits_as_zeek() {
        let data = include_str!("../tests/data/zeek_doubles.txt");
        let mut n = 0;
        for line in data.lines() {
            let (bits, want) = line.split_once(' ').unwrap();
            let v = f64::from_bits(u64::from_str_radix(bits, 16).unwrap());
            assert_eq!(json(v), want, "{bits}");
            n += 1;
        }
        assert!(n > 1000, "{n}");
    }
}
