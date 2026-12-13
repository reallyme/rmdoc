<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# rMdoc Rust reader

`reallyme-mdoc-reader` verifies ISO/IEC 18013-5 mobile documents (mdoc),
including mobile driving licences (mDL), against the reader's request and
session transcript.

```sh
cargo add reallyme-mdoc-reader --features native,sdk,mdl
```

Use `native` for the native provider or `wasm` for WebAssembly. The `sdk` feature
enables typed and binary Protobuf operations. The `mdl` feature enables mDL
profile decisions. Applications provide the acquired transport, trusted issuer
policy, and certificate status.

See the [reader integration guide](https://github.com/reallyme/rmdoc/blob/main/docs/rust_integration.md)
for operation selection and caller responsibilities. The minimum supported Rust
version is 1.100.1. See [LICENSE-MIT](https://github.com/reallyme/rmdoc/blob/main/LICENSE-MIT), [LICENSE-APACHE](https://github.com/reallyme/rmdoc/blob/main/LICENSE-APACHE), and [NOTICE](https://github.com/reallyme/rmdoc/blob/main/NOTICE).
