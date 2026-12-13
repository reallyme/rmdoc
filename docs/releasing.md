<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Building, checking and releasing

This guide is for maintainers. It covers the local checks, the CI lanes and
the crates.io release procedure.

## Toolchain

The workspace pins Rust 1.100.1 in `rust-toolchain.toml` and uses edition 2024
with resolver 3. The isolated `fuzz/` workspace uses the same toolchain for
its oracle tests; sanitizer campaigns use a separately pinned nightly (see
[fuzz/README.md](../fuzz/README.md)).

Install [cargo-nextest](https://nexte.st/) for runtime suites. Protobuf checks
need Buf 1.76.0 and `protoc-gen-reallyme-buffa` 0.1.3 (see
[contracts](../contracts/README.md)).

## Native tools

The native binding checks use pinned Kotlin and ktlint artifacts. Install them
outside the checkout and point the scripts at them:

```sh
python3 scripts/install_native_tools.py --directory /absolute/temporary/native-tools
export RMDOC_KOTLIN_HOME=/absolute/temporary/native-tools/kotlinc
export RMDOC_KTLINT_BIN=/absolute/temporary/native-tools/ktlint
```

The installer verifies the checksums recorded in
`.github/native-tools.json`. Kotlin tests need Java 21; set `RMDOC_JAVA_BIN`
if `java` on `PATH` is a different version. Swift tools come from the selected
Xcode toolchain.

## Local checks

```sh
python3 scripts/check_workspace.py           # format, check, clippy, nextest, doctests, script tests
python3 scripts/check_workspace.py --fuzz    # retained fuzz oracles
python3 scripts/check_protobuf.py            # schema lint, compatibility, generation, fixtures
python3 scripts/check_native_batch.py        # C, Swift and Kotlin bindings (macOS host)
python3 scripts/check_release_dependencies.py
```

`check_workspace.py` runs with `RUSTFLAGS=-Dwarnings`, checks the standalone
facade feature combinations, and runs runtime suites with nextest and doctests
separately with `cargo test --doc`. See the
[validation guide](../conformance/README.md) for what these checks cover.

## CI lanes

| Workflow | Purpose |
| --- | --- |
| `ci.yml` (Required CI) | Aggregates the lanes below for pull requests, merge queue and `main` |
| `checks.yml` | Workspace checks, native bindings and release-profile dependency qualification |
| `protobuf-ci.yml` | Protobuf contract verification |
| `fuzz.yml` | Retained fuzz oracles and fuzz dependency licences |
| `fuzz-scheduled.yml` | Scheduled sanitizer campaigns |
| `release-readiness.yml` | The pinned public release-readiness checker |

All lanes run on Rust 1.100.1. Swift and Kotlin host tests use the shipping
Rust library with synthetic fixtures.

## Release readiness checker

The policy lane runs ReallyMe Release Readiness 0.9.18, pinned to commit
`edded9c6625f9fca72dd523fa900989e261f8a5d`. To check public-repository policy
before publication, check out that commit and run from this repository's Git
checkout:

```sh
RELEASE_READINESS_PUBLIC_REPO=true node /path/to/release-readiness/scripts/run-consumer-check.mjs
```

The checker validates the `protocol-engine` repository shape, workflow pinning
and the Protobuf contract policy. The public `conformance/` directory must
contain only its README. Keep `.github/documentation-policy.json` in step with
the tracked documentation.

## Dependency and licence policy

`deny.toml` and `fuzz/deny.toml` define the advisory, licence and source
policy. CI uses cargo-deny 0.22.3:

```sh
cargo deny --locked --workspace --all-features --config deny.toml check advisories licenses sources
cargo deny --manifest-path fuzz/Cargo.toml --locked --all-features --config fuzz/deny.toml check licenses sources
```

The fuzz policy additionally permits the NCSA licence for the exact
`libfuzzer-sys` runtime, which never enters a published crate. Lockfiles
retain the resolved archive checksums of the published ReallyMe
dependencies.

## Releasing to crates.io

All ten workspace crates are published together.

Publishing the GitHub source repository is a separate operation from the
crate release. The crate workflow runs against the public `reallyme/rmdoc`
repository and creates the GitHub release after publishing the crates.

1. In a clean checkout with default Cargo registry settings, verify that
   the workspace and fuzz lockfiles resolve published external dependencies
   from the registry and retain their checksums. Run the locked workspace
   and fuzz checks and confirm Required CI passed for the exact source
   commit on `main`.
2. Dispatch **Crates Package Preflight** on `main` with the release version
   (without a leading `v`) and the full source SHA. Preflight copies
   `LICENSE-APACHE`, `LICENSE-MIT` and `NOTICE` into a temporary packaging
   workspace, produces the crate archives and builds the unpacked crates
   together with the locked dependencies.
3. After preflight succeeds, dispatch **Crates.io Release** with the same
   inputs. The workflow verifies the preflight archives, publishes
   dependencies before their consumers, verifies the registry, and creates the
   `rmdoc-v<version>` tag and GitHub release for that source SHA.

Every release requires explicit maintainer authorisation for the version and
commit.
