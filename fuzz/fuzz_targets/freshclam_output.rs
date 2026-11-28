#![no_main]

use clamui_core::updater::interpret_result;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut streams = data.splitn(2, |byte| *byte == 0);
    let stdout = streams.next().unwrap_or_default();
    let stderr = streams.next().unwrap_or_default();
    let exit_code = i32::from(data.first().copied().unwrap_or(0) % 3);
    let _ = interpret_result(
        String::from_utf8_lossy(stdout).into_owned(),
        String::from_utf8_lossy(stderr).into_owned(),
        exit_code,
    );
});
