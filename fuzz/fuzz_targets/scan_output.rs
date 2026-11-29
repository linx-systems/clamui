#![no_main]

use clamui_core::scan_parser::fuzz_scan_output;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut streams = data.splitn(2, |byte| *byte == 0);
    let stdout = streams.next().unwrap_or_default();
    let stderr = streams.next().unwrap_or_default();
    let exit_code = i32::from(data.first().copied().unwrap_or(0) % 3);
    fuzz_scan_output(stdout, stderr, exit_code);
});
