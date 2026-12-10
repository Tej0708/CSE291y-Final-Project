#![no_main]

use arbitrary::Unstructured;
use kernel::utilities::math;
use libfuzzer_sys::fuzz_target;
use ticktock_spec_fuzz::{check, log2_inputs};

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let (a, b) = log2_inputs(&mut u);

    let r = math::log_base_two(a);
    check!(2, r < 32 && (a <= 1 || r > 0), "log_base_two({a}) = {r} violates the return refinement");
    let expected = a.checked_ilog2().unwrap_or(0);
    check!(3, r == expected, "log_base_two({a}) = {r}, expected {expected}");

    let r = math::log_base_two_u64(b);
    check!(2, r < 64 && (b <= 1 || r > 0), "log_base_two_u64({b}) = {r} violates the return refinement");
    let expected = b.checked_ilog2().unwrap_or(0);
    check!(3, r == expected, "log_base_two_u64({b}) = {r}, expected {expected}");
});
