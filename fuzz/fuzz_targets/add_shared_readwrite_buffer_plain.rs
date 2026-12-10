//! Plain baseline for `add_shared_readwrite_buffer` with identical decoding and no oracle.
#![no_main]

use arbitrary::Unstructured;
use kernel::fuzz_shim;
use libfuzzer_sys::fuzz_target;
use ticktock_spec_fuzz::{gen_allocator, interesting_or_arbitrary, sink, small};

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Some(mut alloc) = gen_allocator(&mut u) else {
        return;
    };
    let ms0 = alloc.breaks.memory_start.as_usize();
    let ab0 = alloc.breaks.app_break.as_usize();
    let pre_start = ms0 + (small(&mut u) % (ab0 - ms0));
    let pre_size = 1 + (small(&mut u) % (ab0 - pre_start));
    let _ = fuzz_shim::a_add_shared_readonly_buffer(&mut alloc, pre_start, pre_size);

    let start = interesting_or_arbitrary(&mut u) as u32 as usize;
    let size = small(&mut u);

    let out = fuzz_shim::a_add_shared_readwrite_buffer(&mut alloc, start, size);
    sink(out.is_ok() as usize);
});
