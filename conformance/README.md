<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Validation

This guide describes the repository's permanent validation and how to run it.
All public checks are self-contained: they need no credential captures,
standards text, external source trees or physical devices.

## Coverage

The public suite exercises protocol encoding, issuer and device
authentication, trust and status policy, session state, SDK contracts, and
native bindings. It includes rejection cases, ownership doctests and fuzz
oracles. Use the [fixture index](../vectors/README.md) and the
[fuzz guide](../fuzz/README.md) to find retained inputs.

## Running the checks

```sh
python3 scripts/check_workspace.py          # product checks
python3 scripts/check_workspace.py --fuzz   # retained fuzz oracles
python3 scripts/check_protobuf.py           # SDK contract
python3 scripts/check_native_batch.py       # native bindings (macOS host)
```

`check_workspace.py` runs, with warnings denied:

```sh
cargo fmt --all --check
cargo check --workspace --all-targets --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo nextest run --workspace --all-features --locked
cargo test --workspace --all-features --doc --locked
python3 -m unittest discover -s scripts/tests -p 'test_*.py'
```

It also checks the facade's standalone feature combinations and a
no-default-features Clippy pass. Runtime suites use nextest; doctests,
including compile-fail ownership tests, run separately because nextest does
not execute them. The `--fuzz` mode runs the same commands against
`fuzz/Cargo.toml`.

Sanitizer campaigns are described in [fuzz/README.md](../fuzz/README.md).

## Limits

Passing these checks does not establish full ISO/IEC 18013-5 conformance,
ISO/IEC TS 18013-6 conformity, AAMVA or European certification, or
interoperability with any particular wallet or platform. Physical BLE and NFC
behaviour, operating-system lifecycle events and deployed trust and status
services are outside the scope of these tests and must be qualified for each
deployment. A bounded fuzz campaign does not prove the absence of defects.

This directory intentionally contains only this guide; retained fixtures live
in `vectors/` and `fuzz/`.
