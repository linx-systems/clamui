# Parser fuzzing

The fuzz targets use cargo-fuzz and AddressSanitizer on Linux. Install the same
Rust nightly and cargo-fuzz version as the [CI workflow](../.github/workflows/fuzz.yml).
The core requires a C++ compiler, `pkg-config`, and the GLib development headers.

Run a target from the repository root. The first corpus directory receives new
inputs, while the checked-in seeds stay unchanged.

```sh
target=scan_output # or clamav_config or freshclam_output
cargo +nightly-2026-11-25 fetch --manifest-path fuzz/Cargo.toml --locked
mkdir -p "fuzz/corpus/$target"
cargo +nightly-2026-11-25 fuzz run --codegen-units 8 "$target" \
  "fuzz/corpus/$target" "fuzz/seeds/$target" -- -max_total_time=180 -max_len=16384
```

- `scan_output` feeds raw `clamscan` and `clamdscan` output to the core's stream parser.
  The seeds include a ClamAV 1.5.4 transcript from a clean scan with a redacted path,
  and a detection transcript adapted from the core scanner tests.
- `clamav_config` checks that parsing and serializing preserve the directive
  values and their order. The seeds are excerpts of `clamd.conf` and `freshclam.conf`.
- `freshclam_output` exercises update status, diagnostics, and CDN rate-limit
  handling. The seeds model ClamAV database status and rate-limit messages.

Pass a saved crash input as the only corpus argument to replay it. For example,
`cargo +nightly-2026-11-25 fuzz run --codegen-units 8 "$target" fuzz/artifacts/.../crash-...`.
