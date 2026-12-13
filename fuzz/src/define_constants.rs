// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Local per-invocation work cap for the foundation test oracles.
pub const MAX_FUZZ_INPUT_BYTES: usize = 4096;
/// Local protected-buffer and decoded-payload limit used by these test oracles.
pub const MAX_OWNED_BYTES: usize = 256;
