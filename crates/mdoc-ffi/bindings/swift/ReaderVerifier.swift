// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import ReallyMeMdocReaderNative

// Compile this file only with the native-verification library feature; the
// request encoder alone does not require it.
public enum ReaderVerifier {
    /// Verify one binary EncodeRequest during the embedding Rust worker's
    /// synchronous invocation. The ticket belongs to that worker and scope.
    /// Decode VerifyResponse in the callback. Explicit copies remain under
    /// the caller's cleanup policy.
    public static func withVerifiedResponse<T>(
        ticket: Int64,
        request: [UInt8],
        read: (UnsafeBufferPointer<UInt8>) -> T
    ) throws(ReaderNativeError) -> T {
        let result = request.withUnsafeBufferPointer {
            reallyme_mdoc_reader_verify_proximity_v1(ticket, $0.baseAddress, $0.count)
        }
        return try NativeReaderResponse.read(result, using: read)
    }
}
