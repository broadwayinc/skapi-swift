import XCTest
@testable import Skapi

/// Offline checks for the 2.9.0 disableMFA proof: the parameter checks that throw before any network
/// call (no proof, empty proof, a code that is not 6 digits). The steps after them (sign-in, MFA
/// status, VerifySoftwareToken, the password check) talk to Cognito and are not covered here.
final class DisableMFATests: XCTestCase {
    // A made-up long-form Project ID (7 parts); nothing is ever sent to it.
    static let projectId = "abcd-0efgh-12345678-1234-1234-1234-123456789012"

    static let noProof = "A current code from the authenticator app (\"code\") or the account password (\"password\") is required to turn off MFA."
    static let badCode = "\"code\" should be the 6 digit code from the authenticator app."

    func makeSkapi() throws -> Skapi {
        try Skapi(projectId: Self.projectId, storage: MemoryStorage(), observeAppLifecycle: false)
    }

    func assertRefused(_ skapi: Skapi, code: String?, password: String?, message: String,
                       file: StaticString = #filePath, line: UInt = #line) async {
        do {
            _ = try await skapi.disableMFA(code: code, password: password)
            XCTFail("disableMFA should have thrown", file: file, line: line)
        } catch let err as SkapiError {
            XCTAssertEqual(err.code, "INVALID_PARAMETER", file: file, line: line)
            XCTAssertEqual(err.message, message, file: file, line: line)
        } catch {
            XCTFail("unexpected error \(error)", file: file, line: line)
        }
    }

    func testNoProofIsRefused() async throws {
        await assertRefused(try makeSkapi(), code: nil, password: nil, message: Self.noProof)
    }

    func testEmptyProofIsRefused() async throws {
        await assertRefused(try makeSkapi(), code: "", password: "", message: Self.noProof)
    }

    func testCodeThatIsNotSixDigitsIsRefused() async throws {
        let skapi = try makeSkapi()
        for code in ["12345", "1234567", "abcdef", "12 34 5", " "] {
            await assertRefused(skapi, code: code, password: nil, message: Self.badCode)
        }
    }

    func testBadCodeIsRefusedEvenWithAPassword() async throws {
        // the code wins when both are given, so a malformed one is not skipped for the password
        await assertRefused(try makeSkapi(), code: "12345", password: "a password", message: Self.badCode)
    }
}
