#![cfg(fuzzing)]

use kernel::utilities::math;
use std::panic::catch_unwind;

#[test]
fn closest_power_of_two_zero_is_admitted_by_requires_but_underflows() {
    // 0 <= u32::MAX / 2 + 1, so the requires clause admits num == 0.
    assert!(catch_unwind(|| math::closest_power_of_two(0)).is_err());
    assert!(catch_unwind(|| math::closest_power_of_two_usize(0)).is_err());
}

#[test]
#[cfg(target_pointer_width = "64")]
fn log_base_two_u32_usize_underflows_on_64_bit_hosts() {
    assert_eq!(math::log_base_two_u32_usize(0), 0);
    assert!(catch_unwind(|| math::log_base_two_u32_usize(1)).is_err());
    assert!(catch_unwind(|| math::log_base_two_u32_usize(512)).is_err());
}
