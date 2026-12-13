// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package com.reallyme.mdoc

// Begin schema-owned native error declarations.
public enum class ReaderNativeError(
    public val nativeCode: Long,
) {
    INVALID_BUFFER(-1),
    SIZE_LIMIT(-2),
    INVALID_HANDLE(-3),
    BUFFER_TOO_SMALL(-4),
    RESOURCE_EXHAUSTED(-5),
    RESPONSE_ENCODING(-6),
    INTERNAL_FAILURE(-7),
    PLATFORM_FAILURE(-8),
    ;

    // End schema-owned native error declarations.

    internal companion object {
        fun checked(value: Long): Long {
            if (value < 0) {
                throw ReaderNativeException(entries.firstOrNull { it.nativeCode == value } ?: INTERNAL_FAILURE)
            }
            return value
        }
    }
}

public class ReaderNativeException(
    public val code: ReaderNativeError,
) : RuntimeException()

private object NativeRequestBridge {
    @JvmStatic external fun nativeEncode(request: ByteArray): Long

    @JvmStatic external fun nativeVerifyBatch(
        ticket: Long,
        request: ByteArray,
    ): Long

    @JvmStatic external fun nativeVerifyProximity(
        ticket: Long,
        request: ByteArray,
    ): Long

    @JvmStatic external fun nativeLength(handle: Long): Long

    @JvmStatic external fun nativeCopy(
        handle: Long,
        response: ByteArray,
    ): Long

    @JvmStatic external fun nativeRelease(handle: Long): Long
}

public object ReaderRequestEncoder {
    /**
     * Encode a binary Protobuf request on a worker thread. Response bytes are
     * cleared when the callback exits. Explicit copies are owned by the caller.
     */
    @JvmStatic
    public fun <T> withEncodedRequest(
        request: ByteArray,
        read: (ByteArray) -> T,
    ): T = NativeReaderResponse.read({ NativeRequestBridge.nativeEncode(request) }, read)
}

public object ReaderVerifier {
    /** Run a generated VerifyBatchRequest on its provisioning worker. Decode
     * VerifyBatchResponse within read. The staging array is cleared on return
     * or exception; explicit copies are owned by the caller. Requires native-batch.
     */
    @JvmStatic
    public fun <T> withVerifiedBatchResponse(
        ticket: Long,
        request: ByteArray,
        read: (ByteArray) -> T,
    ): T = NativeReaderResponse.read({ NativeRequestBridge.nativeVerifyBatch(ticket, request) }, read)

    /**
     * Verify one binary EncodeRequest during the embedding Rust worker's
     * synchronous invocation. Decode VerifyResponse within read. Explicit
     * copies are owned by the caller.
     */
    @JvmStatic
    public fun <T> withVerifiedResponse(
        ticket: Long,
        request: ByteArray,
        read: (ByteArray) -> T,
    ): T = NativeReaderResponse.read({ NativeRequestBridge.nativeVerifyProximity(ticket, request) }, read)
}

private object NativeReaderResponse {
    private val available: Boolean by lazy {
        try {
            System.loadLibrary("reallyme_mdoc_reader_ffi")
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    fun <T> read(
        start: () -> Long,
        read: (ByteArray) -> T,
    ): T {
        if (!available) throw ReaderNativeException(ReaderNativeError.PLATFORM_FAILURE)
        val handle = native(start)
        if (handle == 0L) throw ReaderNativeException(ReaderNativeError.INTERNAL_FAILURE)
        try {
            val size = native { NativeRequestBridge.nativeLength(handle) }
            if (size !in 1..Int.MAX_VALUE.toLong()) {
                throw ReaderNativeException(ReaderNativeError.INTERNAL_FAILURE)
            }
            val response = ByteArray(size.toInt())
            try {
                if (native { NativeRequestBridge.nativeCopy(handle, response) } != size) {
                    throw ReaderNativeException(ReaderNativeError.INTERNAL_FAILURE)
                }
                return read(response)
            } finally {
                response.fill(0)
            }
        } finally {
            release(handle)
        }
    }

    private fun release(handle: Long) {
        try {
            NativeRequestBridge.nativeRelease(handle)
        } catch (_: UnsatisfiedLinkError) {
            // Preserve the original error if the loaded library has the wrong ABI.
        }
    }

    private fun native(call: () -> Long): Long =
        try {
            ReaderNativeError.checked(call())
        } catch (_: UnsatisfiedLinkError) {
            throw ReaderNativeException(ReaderNativeError.PLATFORM_FAILURE)
        }
}
