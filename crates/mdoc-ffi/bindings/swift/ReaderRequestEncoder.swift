// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import Darwin
import ReallyMeMdocReaderNative

// Begin schema-owned native error declarations.
public enum ReaderNativeError: Int64, Error, Sendable {
    case `invalidBuffer` = -1
    case `sizeLimit` = -2
    case `invalidHandle` = -3
    case `bufferTooSmall` = -4
    case `resourceExhausted` = -5
    case `responseEncoding` = -6
    case `internalFailure` = -7
    case `platformFailure` = -8
    // End schema-owned native error declarations.

    fileprivate static func checked(_ result: Int64) throws(ReaderNativeError) -> Int64 {
        guard result >= 0 else {
            throw ReaderNativeError(rawValue: result) ?? .internalFailure
        }
        return result
    }
}

public enum ReaderRequestEncoder {
    /// Encode a serialized Protobuf request on a worker thread. The callback
    /// borrows the serialized response until it returns. Explicit copies made
    /// by the caller remain under the caller's ownership and cleanup policy.
    /// Return a typed Result from read for application or Protobuf decoding failures;
    /// this operation throws only schema-owned native status reasons.
    public static func withEncodedRequest<T>(
        _ request: [UInt8],
        read: (UnsafeBufferPointer<UInt8>) -> T
    ) throws(ReaderNativeError) -> T {
        let result = request.withUnsafeBufferPointer {
            reallyme_mdoc_reader_request_encode_v1($0.baseAddress, $0.count)
        }
        return try NativeReaderResponse.read(result, using: read)
    }
}

enum NativeReaderResponse {
    static func read<T>(
        _ result: Int64,
        using read: (UnsafeBufferPointer<UInt8>) -> T
    ) throws(ReaderNativeError) -> T {
        let handle = try ReaderNativeError.checked(result)
        guard handle > 0 else { throw ReaderNativeError.internalFailure }
        defer { _ = reallyme_mdoc_reader_response_release_v1(handle) }

        let size = try ReaderNativeError.checked(reallyme_mdoc_reader_response_length_v1(handle))
        guard let count = Int(exactly: size), count > 0 else {
            throw ReaderNativeError.internalFailure
        }
        var bytes = [UInt8](repeating: 0, count: count)
        defer {
            bytes.withUnsafeMutableBytes {
                if let base = $0.baseAddress { _ = memset_s(base, $0.count, 0, $0.count) }
            }
        }
        let written = try ReaderNativeError.checked(
            bytes.withUnsafeMutableBufferPointer {
                reallyme_mdoc_reader_response_copy_v1(handle, $0.baseAddress, $0.count)
            })
        guard written == size else { throw ReaderNativeError.internalFailure }
        return bytes.withUnsafeBufferPointer(read)
    }
}
