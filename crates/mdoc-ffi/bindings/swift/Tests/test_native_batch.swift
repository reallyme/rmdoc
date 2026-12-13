// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

private enum FixtureFailure: Error { case mismatch, stop, execution }
private typealias Consumer =
    @convention(c) (Int64, UnsafePointer<UInt8>?, UInt, UnsafePointer<UInt8>?, UInt, UInt32) -> Int32
@_silgen_name("rmdoc_test_run_batch")
private func runBatch(_ mode: UInt32, _ edition: UInt32, _ stops: UInt32, _ consume: Consumer) -> Int32
private func consumeBatch(
    _ ticket: Int64, _ input: UnsafePointer<UInt8>?, _ count: UInt, _ expected: UnsafePointer<UInt8>?,
    _ expectedCount: UInt, _ stops: UInt32
) -> Int32 {
    guard count <= 2_097_152, expectedCount <= 2_097_152, let input, let expected else { return 1 }
    let request = Array(UnsafeBufferPointer(start: input, count: Int(count)))
    let bytes = UnsafeBufferPointer(start: expected, count: Int(expectedCount))
    do {
        let outcome: Result<Void, FixtureFailure> = try ReaderVerifier.withVerifiedBatchResponse(
            ticket: ticket, request: request
        ) { response in
            guard response.elementsEqual(bytes) else { return .failure(.mismatch) }
            return stops == 0 ? .success(()) : .failure(.stop)
        }
        switch outcome {
        case .success: return stops == 0 ? 0 : 1
        case .failure(.stop): return stops == 0 ? 1 : 0
        case .failure: return 1
        }
    } catch { return 1 }
}
@main
struct NativeBatchFixture {
    static func main() throws {
        for edition: UInt32 in [1, 2] {
            for mode: UInt32 in 0...16 {
                for stops: UInt32 in [0, 1] {
                    guard runBatch(mode, edition, stops, consumeBatch) == 0 else { throw FixtureFailure.execution }
                }
            }
            for _ in 0..<20 {
                guard runBatch(0, edition, 1, consumeBatch) == 0 else { throw FixtureFailure.execution }
            }
        }
    }
}
