// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package com.reallyme.mdoc

import java.nio.file.Files
import java.nio.file.Path

private class StopReading : RuntimeException()

fun main(arguments: Array<String>) {
    check(ReaderNativeError.entries.map { it.nativeCode } == listOf(-1L, -2L, -3L, -4L, -5L, -6L, -7L, -8L))
    check(arguments.size == 2)
    val request = Files.readAllBytes(Path.of(arguments[0]))
    val expected = Files.readAllBytes(Path.of(arguments[1]))
    repeat(20) {
        try {
            ReaderRequestEncoder.withEncodedRequest(request) { throw StopReading() }
        } catch (_: StopReading) {
        }
    }

    val temporary =
        ReaderRequestEncoder.withEncodedRequest(request) { bytes ->
            check(bytes.contentEquals(expected))
            bytes
        }
    check(temporary.all { it == 0.toByte() })

    ReaderRequestEncoder.withEncodedRequest(byteArrayOf()) { failure ->
        check(failure.contentEquals(byteArrayOf(0x10, 0x02)))
    }
    val sizeError =
        runCatching {
            ReaderRequestEncoder.withEncodedRequest(
                ByteArray(2_097_153),
            ) { error("oversized request reached callback") }
        }.exceptionOrNull()
    check(sizeError is ReaderNativeException && sizeError.code == ReaderNativeError.SIZE_LIMIT)
}
