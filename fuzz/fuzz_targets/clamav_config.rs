#![no_main]

use clamui_core::config::fuzz_config_round_trip;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzz_config_round_trip(data);
});
