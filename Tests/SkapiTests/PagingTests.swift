import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import Skapi

/// Lists read page by page with fetchMore while the same query is started over: no page is lost,
/// repeated or read for ever. The server is a stub, no network.
final class PagingTests: XCTestCase {
    final class Stub: URLProtocol, @unchecked Sendable {
        nonisolated(unsafe) static var hold: DispatchSemaphore?
        nonisolated(unsafe) static var waiting = DispatchSemaphore(value: 0)
        nonisolated(unsafe) static var holdAt = 1
        static let pages = 5
        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
        override func stopLoading() {}
        override func startLoading() {
            // The place travels in the query: a stub does not always see the body.
            let q = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?.queryItems ?? []
            let key = q.first { $0.name == "startKey" }?.value ?? ""
            let p = Int(key.filter { $0.isNumber }) ?? 0
            let answer = { [self] in
                let body = "{\"list\":[\(p)],\"startKey\":\(p + 1 < Stub.pages ? "{\"p\":\(p + 1)}" : "\"end\""),\"endOfList\":\(p + 1 >= Stub.pages)}"
                let res = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
                client?.urlProtocol(self, didReceive: res, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: Data(body.utf8))
                client?.urlProtocolDidFinishLoading(self)
            }
            guard p == Stub.holdAt, let h = Stub.hold else { return answer() }
            Stub.hold = nil
            Stub.waiting.signal()
            DispatchQueue.global().async { _ = h.wait(timeout: .now() + 5); answer() }
        }
    }

    private func requester() -> Requester {
        let c = URLSessionConfiguration.ephemeral
        c.protocolClasses = [Stub.self]
        return Requester(service: "s", owner: "o", version: "test", targetCDN: nil, timeout: 20, session: URLSession(configuration: c))
    }
    private func page(_ r: Requester, _ more: Bool) async throws -> (Int, Bool) {
        let res = try await r.request("https://stub.test/list", ["id": 1], method: "GET", fetchOptions: ["limit": 1, "fetchMore": JSON(booleanLiteral: more)])
        let o: JSONObject = try XCTUnwrap(res.object)
        return (Int(o["list"]!.jsonString.filter { $0.isNumber }) ?? -1, o["endOfList"] == JSON(booleanLiteral: true))
    }
    private func toEnd(_ r: Requester, before: (Int) async throws -> Void = { _ in }) async throws -> [Int] {
        var got: [Int] = []
        for i in 0..<20 {
            try await before(i)
            let (item, end) = try await page(r, i > 0)
            got.append(item)
            if end { break }
        }
        return got
    }

    func testEveryPageOnce() async throws {
        let got = try await toEnd(requester())
        XCTAssertEqual(got, [0, 1, 2, 3, 4])
    }

    func testAskedForAgainBeforeItsFirstPageCame() async throws {
        let r = requester(), hold = DispatchSemaphore(value: 0)
        Stub.holdAt = 0
        defer { Stub.holdAt = 1 }
        Stub.hold = hold
        let other = Task { try await self.page(r, false) }
        for _ in 0..<500 where Stub.hold != nil { try await Task.sleep(nanoseconds: 10_000_000) }
        let a = try await page(r, false).0, b = try await page(r, true).0
        hold.signal()
        _ = try await other.value
        XCTAssertEqual([a, b], [0, 1])
    }

    func testStartedOverWhileAPageWasOnItsWay() async throws {
        for at in 0..<4 {
            let r = requester()
            _ = try await page(r, false)
            let hold = DispatchSemaphore(value: 0)
            Stub.hold = hold
            let old = Task { try await self.page(r, true) }
            for _ in 0..<500 where Stub.hold != nil { try await Task.sleep(nanoseconds: 10_000_000) }
            let got = try await toEnd(r) { i in
                if i == at { hold.signal(); _ = try await old.value }
            }
            XCTAssertEqual(got, [0, 1, 2, 3, 4], "the old page answers before page \(at + 1)")
        }
    }
}
