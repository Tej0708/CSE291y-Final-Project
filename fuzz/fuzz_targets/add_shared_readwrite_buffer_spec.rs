#![no_main]

use arbitrary::Unstructured;
use kernel::fuzz_shim::{self, Snapshot};
use libfuzzer_sys::fuzz_target;
use ticktock_spec_fuzz::{check, check_invariants, gen_allocator, interesting_or_arbitrary, small};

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
    let end = start.wrapping_add(size);

    let before = Snapshot::take(&alloc);
    let old_hwm = before.breaks.high_water_mark.as_usize();

    let out = fuzz_shim::a_add_shared_readwrite_buffer(&mut alloc, start, size);

    // INVARIANTS (L1): `ensures self: Self`
    check_invariants(&alloc);

    match out {
        Ok(()) => {
            // SEMANTIC (L3): gate in_app_ram_memory(start, end) held, so
            // end <= app_break and the watermark must absorb buf_end.
            let b = &alloc.breaks;
            let in_ram = end >= start
                && start >= before.breaks.memory_start.as_usize()
                && end <= before.breaks.app_break.as_usize();
            if in_ram {
                check!(
                    3,
                    b.high_water_mark.as_usize() == old_hwm.max(end),
                    "Ok: hwm={:#x} != max(old_hwm={old_hwm:#x}, buf_end={end:#x})",
                    b.high_water_mark.as_usize()
                );
                check!(
                    3,
                    b.high_water_mark.as_usize() >= before.breaks.high_water_mark.as_usize(),
                    "Ok: watermark decreased"
                );
            } else {
                // Ok via no flash branch in this function: only ram path exists,
                // so Ok with !in_ram is itself unexpected.
                check!(3, false, "Ok(()) but buffer not in app ram memory");
            }
        }
        Err(()) => {
            check!(
                2,
                before.state_equal(&alloc),
                "Err but state changed (ensures self: Self / no partial update)"
            );
        }
    }
});
