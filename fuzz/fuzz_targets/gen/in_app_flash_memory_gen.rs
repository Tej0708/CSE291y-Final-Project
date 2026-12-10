#![no_main]

use arbitrary::Unstructured;
use kernel::fuzz_shim::{self, Snapshot};
use libfuzzer_sys::fuzz_target;
use ticktock_spec_fuzz::{check, check_invariants, gen_allocator, interesting_or_arbitrary, small, U32MAX};

/// SpecView: the ghost refinement fields of AppBreaks made runtime-observable.
struct SpecView {
    memory_start: usize, memory_size: usize, app_break: usize,
    high_water_mark: usize, kernel_break: usize, flash_start: usize, flash_size: usize,
}

impl SpecView {
    fn of(a: &kernel::fuzz_shim::TestAllocator) -> Self {
        let b = &a.breaks;
        Self {
            memory_start: b.memory_start.as_usize(), memory_size: b.memory_size,
            app_break: b.app_break.as_usize(), high_water_mark: b.high_water_mark.as_usize(),
            kernel_break: b.kernel_break.as_usize(), flash_start: b.flash_start.as_usize(),
            flash_size: b.flash_size,
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Some(mut alloc) = gen_allocator(&mut u) else { return; };
let start = interesting_or_arbitrary(&mut u) as u32 as usize;
    let end = interesting_or_arbitrary(&mut u) as u32 as usize;
    let before = Snapshot::take(&alloc);

    let out = fuzz_shim::a_in_app_flash_memory(&alloc, start, end);
    let v = SpecView::of(&alloc);
    let _ = &before;

    // INVARIANTS (L1) — generated from the AppBreaks/AppMemoryAllocator
    // invariant attributes (see census: refinement-decl rows)
    check_invariants(&alloc);
    // ENSURES (L2) — generated from the sig's return refinement
    check!(2, out == (end >= start && start >= v.flash_start && end <= v.flash_start + v.flash_size), "return value violates sig refinement");
});
