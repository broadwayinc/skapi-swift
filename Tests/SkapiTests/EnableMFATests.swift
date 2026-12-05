import XCTest
@testable import Skapi

/// Offline checks for enableMFA(code:password:) (2.9.0): a code that is not 6 digits is refused
/// before any network call, with or without a password. The steps after it (sign-in, MFA status, the
/// password check, VerifySoftwareToken, GlobalSignOut and the sign-in again) talk to Cognito and are
/// not covered here.
final class EnableMFATests: XCTestCase {
    // A made-up long-form Project ID (7 parts); nothing is ever sent to it.
    static let projectId = "abcd-0efgh-12345678-1234-1234-1234-123456789012"

    func makeSkapi() throws -> Skapi {
        try Skapi(projectId: Self.projectId, storage: MemoryStorage(), observeAppLifecycle: false)
    }

    func testCodeThatIsNotSixDigitsIsRefused() async throws {
        let skapi = try makeSkapi()
        for (code, password) in [("12345", nil), ("abcdef", nil), ("", "a password"), ("1234567", "a password")] as [(String, String?)] {
            do {
                _ = try await skapi.enableMFA(code: code, password: password)
                XCTFail("enableMFA should have thrown for \(code)")
            } catch let err as SkapiError {
                XCTAssertEqual(err.code, "INVALID_PARAMETER", "code for \(code)")
                XCTAssertEqual(err.message, "\"code\" should be the 6 digit code from the authenticator app.", "message for \(code)")
            }
        }
    }
}
