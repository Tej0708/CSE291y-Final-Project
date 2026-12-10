#![no_main]

use arbitrary::Unstructured;
use kernel::utilities::math;
use libfuzzer_sys::fuzz_target;
use ticktock_spec_fuzz::{check, pow2_input, POW2_BOUND};

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let num = pow2_input(&mut u);

    let r = math::closest_power_of_two(num);
    check!(2, r >= num && r / 2 <= num && num <= POW2_BOUND,
        "closest_power_of_two({num}) = {r} violates the return refinement");
    check!(3, r == num.next_power_of_two(),
        "closest_power_of_two({num}) = {r}, expected {}", num.next_power_of_two());

    let n = num as usize;
    let r = math::closest_power_of_two_usize(n);
    check!(2, r >= n && r / 2 <= n && (r < 16 || r % 16 == 0) && r <= POW2_BOUND as usize,
        "closest_power_of_two_usize({n}) = {r} violates the return refinement");
    check!(3, r == n.next_power_of_two(),
        "closest_power_of_two_usize({n}) = {r}, expected {}", n.next_power_of_two());
});
