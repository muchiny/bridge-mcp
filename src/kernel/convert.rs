//! Conversions between number types that say what happens at the edge.
//!
//! `as` converts in silence: it cuts an integer that does not fit and rounds
//! a float. Each function here is one conversion, says what it does with a
//! value that does not fit, and is proved to do so for every input (the
//! `proofs` module, run by `make kani`).

use std::time::Duration;

/// The whole milliseconds of `elapsed`, and `u64::MAX` when there are more.
#[must_use]
pub fn elapsed_ms(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// `n` as a `u64`, and `u64::MAX` where a `usize` is wider than that.
#[must_use]
pub fn usize_to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `n` as a `usize`, and `usize::MAX` where it does not fit: a size asked
/// for beyond what the target can address is the largest it can address.
#[must_use]
pub fn u64_to_usize(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// `n` as the nearest `f64`: exact up to 2^53, rounded beyond.
///
/// For ratios and rates that are shown, never for a count that is kept.
#[must_use]
#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "the one place an integer becomes a float; no lossless conversion exists, and the \
              rounding is the documented behaviour"
)]
pub fn u64_to_f64(n: u64) -> f64 {
    n as f64
}

/// The whole part of `x`: 0 for a negative number and for NaN, `u64::MAX`
/// for what is too large.
#[must_use]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the one place a float becomes an integer; `as` saturates and maps NaN to 0, which \
              is the documented behaviour and is proved below"
)]
pub fn f64_to_u64(x: f64) -> u64 {
    x as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_ms_counts_whole_milliseconds_and_saturates() {
        assert_eq!(elapsed_ms(Duration::ZERO), 0);
        assert_eq!(elapsed_ms(Duration::from_micros(1_999)), 1);
        assert_eq!(elapsed_ms(Duration::from_millis(u64::MAX)), u64::MAX);
        assert_eq!(elapsed_ms(Duration::MAX), u64::MAX);
    }

    #[test]
    fn a_size_keeps_its_value_between_usize_and_u64() {
        for n in [0_usize, 1, 4096, usize::MAX] {
            assert_eq!(u64_to_usize(usize_to_u64(n)), n);
        }
        assert_eq!(usize_to_u64(0), 0);
        assert_eq!(u64_to_usize(u64::MAX), usize::MAX);
    }

    #[test]
    fn a_float_is_cut_to_its_whole_part_and_held_to_the_range() {
        assert_eq!(f64_to_u64(0.0), 0);
        assert_eq!(f64_to_u64(1.999), 1);
        assert_eq!(f64_to_u64(-1.0), 0);
        assert_eq!(f64_to_u64(f64::NAN), 0);
        assert_eq!(f64_to_u64(f64::NEG_INFINITY), 0);
        assert_eq!(f64_to_u64(f64::INFINITY), u64::MAX);
        assert_eq!(f64_to_u64(1e30), u64::MAX);
    }

    #[test]
    fn an_integer_becomes_the_nearest_float() {
        assert!((u64_to_f64(0) - 0.0).abs() < f64::EPSILON);
        assert!((u64_to_f64(1 << 53) - 9_007_199_254_740_992.0).abs() < f64::EPSILON);
        assert_eq!(f64_to_u64(u64_to_f64(1 << 53)), 1 << 53);
        assert_eq!(f64_to_u64(u64_to_f64(u64::MAX)), u64::MAX);
    }

    /// Beyond 2^53 an integer is rounded to the nearest float, and halfway
    /// between two to the one whose last bit is even.
    #[test]
    fn an_integer_beyond_two_to_the_fifty_third_is_rounded_to_the_nearest_float() {
        let rounded = |n: u64| f64_to_u64(u64_to_f64(n));
        // Floats are two apart here: an odd integer is halfway.
        assert_eq!(rounded((1 << 53) + 1), 1 << 53);
        assert_eq!(rounded((1 << 53) + 2), (1 << 53) + 2);
        assert_eq!(rounded((1 << 53) + 3), (1 << 53) + 4);
        // And 2048 apart under 2^64, the float above every `u64`.
        assert_eq!(rounded(u64::MAX - 2047), u64::MAX - 2047);
        assert_eq!(rounded(u64::MAX - 1024), u64::MAX - 2047);
        assert_eq!(rounded(u64::MAX - 1023), u64::MAX, "halfway, to 2^64");
    }
}

/// Proofs, for every input: none of these functions panics, and each does
/// at the edge what its documentation says.
#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn elapsed_ms_is_the_millisecond_count_or_the_maximum() {
        let (secs, nanos): (u64, u32) = (kani::any(), kani::any());
        kani::assume(nanos < 1_000_000_000);
        let exact = u128::from(secs) * 1000 + u128::from(nanos / 1_000_000);
        let ms = elapsed_ms(Duration::new(secs, nanos));
        if exact <= u128::from(u64::MAX) {
            assert!(u128::from(ms) == exact);
        } else {
            assert!(ms == u64::MAX);
        }
    }

    #[kani::proof]
    fn a_size_survives_the_round_trip() {
        let n: usize = kani::any();
        assert!(u64_to_usize(usize_to_u64(n)) == n);
        let m: u64 = kani::any();
        let cut = u64_to_usize(m);
        assert!(usize_to_u64(cut) == m || cut == usize::MAX);
    }

    #[kani::proof]
    fn a_float_is_held_to_the_range_of_a_u64() {
        let x: f64 = kani::any();
        let n = f64_to_u64(x);
        if x.is_nan() || x < 1.0 {
            assert!(n == 0);
        }
        if x >= 18_446_744_073_709_551_615.0 {
            assert!(n == u64::MAX);
        }
        if x >= 1.0 && x < 9_007_199_254_740_992.0 {
            // Below 2^53 the whole part is exact: it is within one of `x`.
            let back = u64_to_f64(n);
            assert!(back <= x && x - back < 1.0);
        }
        if x >= 9_007_199_254_740_992.0 && x < 18_446_744_073_709_551_616.0 {
            // From 2^53 a float is a whole number, and it is kept as it is.
            assert!(u64_to_f64(n) == x);
        }
    }

    #[kani::proof]
    fn an_integer_is_exact_as_a_float_up_to_two_to_the_fifty_third() {
        let n: u64 = kani::any();
        let x = u64_to_f64(n);
        assert!(x >= 0.0 && x <= 18_446_744_073_709_551_616.0);
        if n <= (1 << 53) {
            assert!(f64_to_u64(x) == n);
        }
    }

    /// Beyond 2^53 the floats are apart by the weight of the last of the 53
    /// bits a float keeps, counted from the highest bit of `n`: the nearest
    /// is within half of that.
    #[kani::proof]
    fn an_integer_beyond_two_to_the_fifty_third_becomes_the_nearest_float() {
        let n: u64 = kani::any();
        kani::assume(n > (1 << 53));
        let x = u64_to_f64(n);
        let highest_bit = 63 - n.leading_zeros();
        let half_a_step = 1_u64 << (highest_bit - 53);
        if x < 18_446_744_073_709_551_616.0 {
            assert!(f64_to_u64(x).abs_diff(n) <= half_a_step);
        } else {
            // 2^64, the one float above every `u64`.
            assert!(u64::MAX - n < half_a_step);
        }
    }
}
