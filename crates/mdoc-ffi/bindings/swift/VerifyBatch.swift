// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import ReallyMeMdocReaderNative

// Compile this opt-in extension only with the native-batch library feature.
// Keeping it separate preserves single-document consumers' link dependencies.
extension ReaderVerifier {
    /// Run a generated VerifyBatchRequest on its provisioning worker. Decode the
    /// generated VerifyBatchResponse inside read; the borrowed response clears
    /// when read returns. Return a typed Result for consumer decoding failures;
    /// explicit copies remain caller-owned.
    public static func withVerifiedBatchResponse<T>(
        ticket: Int64, request: [UInt8],
        read: (UnsafeBufferPointer<UInt8>) -> T
    ) throws(ReaderNativeError) -> T {
        let result = request.withUnsafeBufferPointer {
            reallyme_mdoc_reader_verify_batch_v1(ticket, $0.baseAddress, $0.count)
        }
        return try NativeReaderResponse.read(result, using: read)
    }
}
