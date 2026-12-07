use std::io::{self, Write};

// An empty anchor requires a unique match. Otherwise, replace the first match
// after the anchor. An empty replacement deletes the matched text.
type Patch = (&'static str, &'static str, &'static str);
type Mutant = (&'static str, &'static str, &'static str, &'static [Patch]);

// (name, category, source file key, patches)
//
// Name prefixes route a mutant to harnesses via TARGETS in run_mutants.py.
// Category is the predicted outcome, checked by the run:
//   l2         caught by the literal Flux spec checks
//   l3         needs the exact-behavior checks
//   h2         same return value; only internal state differs
//   panic      crashes, so both testers catch it
//   underflow  the TickTock paper's underflow bug class
//   equiv      no observable behavior change (control)
//   blind      predicted to evade every check (documents a blind spot)
const MUTANTS: &[Mutant] = &[
    ("M1-ogte-lte", "equiv", "allocator", &[(
        "",
        "if new_break < self.app_break() || new_break >= self.kernel_break() {",
        "if new_break <= self.app_break() || new_break >= self.kernel_break() {",
    )]),
    ("M2-space-flip", "l3", "allocator", &[(
        "",
        "if new_break < self.app_break() || new_break >= self.kernel_break() {",
        "if new_break < self.app_break() || new_break > self.kernel_break() {",
    )]),
    ("M3-drop-set-kernel-break", "h2", "allocator", &[(
        "",
        "            // We always allocate down, so we must lower the\n            // kernel_memory_break.\n            self.set_kernel_break(new_break);",
        "",
    )]),
    ("M4-align-mask", "l3", "allocator", &[(
        "",
        "let alignment_mask = !(align - 1);",
        "let alignment_mask = !align;",
    )]),
    ("M5-align-no-min", "panic", "allocator", &[(
        "",
        "let align = max_usize(align, 2);",
        "let align = align;",
    )]),
    ("M6-hwm-no-max", "h2", "allocator", &[(
        "",
        "            let new_water_mark = max_ptr(self.breaks.high_water_mark, buf_end_addr);\n            self.breaks.high_water_mark = new_water_mark;\n            Ok(())\n        } else {\n            Err(())",
        "            let new_water_mark = buf_end_addr;\n            self.breaks.high_water_mark = new_water_mark;\n            Ok(())\n        } else {\n            Err(())",
    )]),
    ("M7-update-drop-hwm-check", "underflow", "allocator", &[(
        "",
        "            || new_app_break.as_usize() < high_water_mark.as_usize()",
        "",
    )]),
    ("M8-update-no-ab-write", "h2", "allocator", &[(
        "",
        "        let old_break = self.breaks.app_break;\n        self.breaks.app_break = FluxPtrU8::from(new_app_break);",
        "        let old_break = self.breaks.app_break;",
    )]),
    ("M9-update-drop-oom-recheck", "equiv", "allocator", &[(
        "",
        "        if new_app_break > kernel_break.as_usize() {\n            return Err(Error::OutOfMemory);\n        }",
        "",
    )]),
    ("MP1-alloc-drop-zero-check", "l3", "mpu", &[(
        "fn allocate_regions",
        "if region_size > available_size || region_size == 0 {",
        "if region_size > available_size {",
    )]),
    ("MP2-alloc-rnum-off", "blind", "mpu", &[(
        "fn allocate_regions",
        "region_number: max_region_number - 1,",
        "region_number: max_region_number,",
    )]),
    ("MP3-create-start-off", "l3", "mpu", &[(
        "",
        "start: Some(start),\n            size: Some(size),",
        "start: Some(start.wrapping_add(1)),\n            size: Some(size),",
    )]),
    ("MP4-update-strict", "equiv", "mpu", &[(
        "fn update_regions",
        "if region_size > available_size || region_size == 0 {",
        "if region_size >= available_size || region_size == 0 {",
    )]),
    // ---- next_available_ipc_idx ----
    ("MNI1-return-next-slot", "l3", "allocator", &[(
        "",
        "return Some(i);",
        "return Some(i + 1);",
    )]),
    ("MNI2-return-set-slot", "l3", "allocator", &[(
        "",
        "if !region.is_set() {",
        "if region.is_set() {",
    )]),
    // Region 2 (flash) is always set by the constructor, so the scan skips it.
    ("MNI3-scan-from-flash", "equiv", "allocator", &[(
        "",
        "let mut i = FLASH_REGION_NUMBER + 1;",
        "let mut i = FLASH_REGION_NUMBER;",
    )]),
    // ---- allocate_ipc_region ----
    ("MIPC1-drop-region-install", "h2", "allocator", &[(
        "",
        "        self.regions.set(region_idx, region);\n",
        "",
    )]),
    ("MIPC2-size-off-by-one", "l3", "allocator", &[(
        "",
        "R::create_exact_region(region_idx, start, size, permissions)",
        "R::create_exact_region(region_idx, start, size + 1, permissions)",
    )]),
    // The invariant forbids IPC regions overlapping process memory via
    // R::overlaps, which is always false for MpuRegionDefault, and the runtime
    // checks don't test overlap.
    ("MIPC3-drop-app-overlap-check", "blind", "allocator", &[(
        "",
        "        if buf_start < memory_start.as_usize() + memory_size && memory_start.as_usize() < buf_end {\n            return Err(());\n        }\n",
        "",
    )]),
    // ---- get_app_breaks (runs inside the verified constructor) ----
    ("MGAB1-kernel-break-plus-one", "l3", "allocator", &[(
        "",
        "let kernel_break = block_end - initial_kernel_memory_size;",
        "let kernel_break = block_end - initial_kernel_memory_size + 1;",
    )]),
    ("MGAB2-hwm-at-app-break", "l3", "allocator", &[(
        "",
        "let high_water_mark = memory_start;",
        "let high_water_mark = FluxPtrU8::from(app_break);",
    )]),
    // ---- closest_power_of_two{,_usize} ----
    // Without the last shift the result can be a non-power of two that still
    // satisfies the literal bounds (e.g. 2^16 + 1 -> 2^17 - 1).
    ("MCP1-drop-shift-16", "l3", "math", &[(
        "fn closest_power_of_two(mut num: u32)",
        "num |= num >> 16;",
        "",
    )]),
    ("MCP2-usize-drop-increment", "l2", "math", &[(
        "fn closest_power_of_two_usize",
        "num += 1;",
        "",
    )]),
    // ---- log_base_two{,_u64} ----
    ("MLOG1-off-by-one", "l2", "math", &[(
        "fn log_base_two(num: u32)",
        "31 - num.leading_zeros()",
        "32 - num.leading_zeros()",
    )]),
    // For num == 1 both branches return 0.
    ("MLOG2-u64-zero-guard-le1", "equiv", "math", &[(
        "fn log_base_two_u64",
        "if num == 0 {",
        "if num <= 1 {",
    )]),
    // ---- RingBuffer ----
    ("MRB1-dequeue-no-advance", "l2", "ring_buffer", &[(
        "fn dequeue(&mut self)",
        "self.head = (self.head + 1) % self.ring.len();",
        "",
    )]),
    ("MRB2-push-full-no-evict", "l2", "ring_buffer", &[(
        "fn push(&mut self",
        "self.head = (self.head + 1) % self.ring.len();",
        "",
    )]),
    // When the buffer is full and wrapped, len equals ring_len, which
    // violates the literal `len < ring_len` bound.
    ("MRB3-len-wrap-off-by-one", "l2", "ring_buffer", &[(
        "",
        "(self.ring.len() - self.head) + self.tail",
        "(self.ring.len() - self.head) + self.tail + 1",
    )]),
];

fn json_string(out: &mut impl Write, value: &str) -> io::Result<()> {
    write!(out, "\"")?;
    for ch in value.chars() {
        match ch {
            '"' => write!(out, "\\\"")?,
            '\\' => write!(out, "\\\\")?,
            '\x00'..='\x1f' => write!(out, "\\u{:04x}", u32::from(ch))?,
            _ => write!(out, "{ch}")?,
        }
    }
    write!(out, "\"")
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    write!(out, "[")?;
    for (i, &(name, category, source, patches)) in MUTANTS.iter().enumerate() {
        if i != 0 {
            write!(out, ",")?;
        }
        write!(out, "[")?;
        for value in [name, category, source] {
            json_string(&mut out, value)?;
            write!(out, ",")?;
        }
        write!(out, "[")?;
        for (j, &(anchor, old, new)) in patches.iter().enumerate() {
            if j != 0 {
                write!(out, ",")?;
            }
            write!(out, "[")?;
            if !anchor.is_empty() {
                json_string(&mut out, &format!("@{anchor}"))?;
                write!(out, ",")?;
            }
            json_string(&mut out, old)?;
            write!(out, ",")?;
            json_string(&mut out, new)?;
            write!(out, "]")?;
        }
        write!(out, "]]")?;
    }
    writeln!(out, "]")?;
    out.flush()
}
