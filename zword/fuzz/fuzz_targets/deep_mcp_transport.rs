#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| zword_fuzz::run_boundary("deep_mcp_transport", data));
