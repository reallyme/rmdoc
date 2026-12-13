// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
package com.reallyme.mdoc

private class BatchStop : RuntimeException()

public object NativeBatchHarness {
    @JvmStatic external fun nativeRun(
        mode: Int,
        edition: Int,
        throws: Boolean,
    ): Int

    @JvmStatic
    public fun consume(
        ticket: Long,
        input: ByteArray,
        expected: ByteArray,
        stops: Boolean,
    ): Int {
        var staging: ByteArray? = null
        return try {
            try {
                ReaderVerifier.withVerifiedBatchResponse(ticket, input) { response ->
                    staging = response
                    check(response.contentEquals(expected))
                    if (stops) throw BatchStop()
                }
                check(!stops)
            } catch (_: BatchStop) {
                check(stops)
            }
            check(staging?.all { it == 0.toByte() } == true)
            0
        } finally {
            input.fill(0)
            expected.fill(0)
        }
    }
}

fun main() {
    System.loadLibrary("reallyme_mdoc_reader_ffi")
    for (edition in 1..2) {
        for (mode in 0..16) {
            for (stops in listOf(false, true)) {
                check(NativeBatchHarness.nativeRun(mode, edition, stops) == 0)
            }
        }
        repeat(20) { check(NativeBatchHarness.nativeRun(0, edition, true) == 0) }
    }
}
