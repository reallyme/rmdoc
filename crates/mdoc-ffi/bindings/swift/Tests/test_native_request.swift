// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation

private enum TestFailure: Error {
    case arguments
    case stopped
    case bytes
}

@main
struct NativeRequestFixture {
    static func main() throws {
        let reasons: [ReaderNativeError] = [
            .invalidBuffer, .sizeLimit, .invalidHandle,
            .bufferTooSmall, .resourceExhausted, .responseEncoding, .internalFailure, .platformFailure,
        ]
        guard reasons.map({ $0.rawValue }) == [-1, -2, -3, -4, -5, -6, -7, -8] else {
            throw TestFailure.bytes
        }
        let arguments = CommandLine.arguments
        guard arguments.count == 3 else { throw TestFailure.arguments }
        let request = Array(try Data(contentsOf: URL(fileURLWithPath: arguments[1])))
        let expected = Array(try Data(contentsOf: URL(fileURLWithPath: arguments[2])))

        // Aborted consumers exceed the native handle capacity if their
        // responses are leaked instead of released on exit.
        for _ in 0..<20 {
            let outcome: Result<Void, TestFailure> = try ReaderRequestEncoder.withEncodedRequest(request) { _ in
                .failure(.stopped)
            }
            guard case .failure(.stopped) = outcome else { throw TestFailure.bytes }
        }
        guard try ReaderRequestEncoder.withEncodedRequest(request, read: { Array($0) == expected }) else {
            throw TestFailure.bytes
        }
        guard try ReaderRequestEncoder.withEncodedRequest([], read: { Array($0) == [0x10, 0x02] }) else {
            throw TestFailure.bytes
        }
    }
}
