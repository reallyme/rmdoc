// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

private enum FixtureFailure: Error { case unexpectedResult }

@main
struct VerificationLinkFixture {
    static func main() throws {
        do {
            _ = try ReaderVerifier.withVerifiedResponse(ticket: 0, request: []) { _ in
                return Result<Void, FixtureFailure>.failure(.unexpectedResult)
            }
            throw FixtureFailure.unexpectedResult
        } catch ReaderNativeError.invalidHandle {}
    }
}
