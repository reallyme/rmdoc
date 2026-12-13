<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Fuzzing

This isolated workspace contains the reader's fuzz targets, their oracles and
retained seeds. It is permanent test infrastructure, runs without external
sources, and is not published (`publish = false`). It uses Rust 1.100.1,
edition 2024 and resolver 3.

Each target has an oracle that checks invariants over arbitrary input, and
the retained seeds under `fuzz/seeds/<target>` are replayed as ordinary tests.
Where a target needs several inputs, it uses a small synthetic selector or
framing schema in front of the payload; this framing is test infrastructure,
not an ISO wire format.

## Targets

The targets exercise wire decoding and resource limits, request construction,
engagement and session state, signature and certificate handling, disclosure
matching, and mDL policy. Run `cargo +nightly-2026-11-10 fuzz list` from this
workspace for the target names.

## Oracle tests

Run the retained-seed oracle tests on the repository toolchain:

```sh
python3 scripts/check_workspace.py --fuzz
```

This runs `cargo fmt`, `check`, `clippy`, `nextest run` and `test --doc`
against `fuzz/Cargo.toml`. To run one oracle suite:

```sh
cargo nextest run --manifest-path fuzz/Cargo.toml --all-features --locked --test test_batch_acceptance_oracle_tests
```

## Sanitizer campaigns

Sanitizer instrumentation uses `nightly-2026-11-10` and `cargo-fuzz 0.13.2`;
it does not change the workspace toolchain. `--no-cfg-fuzzing` keeps
production validation paths active in dependencies, and AddressSanitizer,
debug assertions and overflow checks stay enabled.

The CI campaign script runs a fixed set of targets (`bounded_bytes`,
`device_response`, `ssi_mso`, `reader_credential`, `batch_acceptance`,
`sdk_batch`, `deployment_trust`):

```sh
python3 scripts/exercise_fuzz.py --runs 10000
```

`--runs` accepts 1 to 1,000,000 (default 1000). To run any other target, use
the same options directly:

```sh
target=mdl_policy
mkdir -p "fuzz/corpus/$target"
cargo +nightly-2026-11-10 fuzz run "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" \
  --no-cfg-fuzzing --sanitizer address --target-dir fuzz/target/instrumented -- \
  -runs=10000 -max_len=4096 -timeout=10 -rss_limit_mb=1024
```

The first corpus directory receives newly discovered inputs; the retained seed
directory is read-only input. `fuzz/corpus`, `fuzz/artifacts`, coverage and
build output are Git-ignored. Minimise any discovered defect into an
independent permanent regression test before treating it as fixed. A run
count bounds one campaign; it does not prove the absence of defects.
Repeatability depends on the toolchain, target, flags and initial corpus.

## Seeds and data handling

Retained seeds are raw data and have no comment headers. `base64url/rfc4648-*`
uses the unpadded examples from
[RFC 4648 section 10](https://www.rfc-editor.org/rfc/rfc4648.html#section-10);
`p256_points/rfc5903-*` uses the responder public point from
[RFC 5903 section 8.1](https://www.rfc-editor.org/rfc/rfc5903.html#section-8.1);
`mac0_verify` uses the synthetic known answer from
`crates/mdoc-crypto/tests/test_mac0_tests.rs`; some `digest_bytes` seeds use
the NIST SHA examples listed in [the vector list](../vectors/README.md).
The `device_engagement/public-key-*` seeds contain a synthetic P-256 public
key derived from test scalar 97. They exercise the same engagement as raw
CBOR and as lower- and uppercase QR URIs. Other seeds cover synthetic
boundary cases and signed test credentials.

Use synthetic inputs only. The fuzz runtime can retain and print crashing
inputs; never feed it real credentials, portraits, session captures or keys.

## Licence policy

The workspace uses [its own licence policy](deny.toml). It keeps the product's
licence allowlist and permits NCSA only for the exact `libfuzzer-sys` 0.4.13
runtime, which never enters a published reader crate.
