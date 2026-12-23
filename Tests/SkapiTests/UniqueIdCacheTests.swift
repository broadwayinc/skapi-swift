import XCTest
@testable import Skapi

/// The unique_id -> record_id cache: the answers of the walk it replaces, at any size, within a part
/// of the free memory. No network.
final class UniqueIdCacheTests: XCTestCase {
    func testAnswersOfTheWalk() {
        var seed: UInt64 = 7
        func rnd(_ n: UInt64) -> UInt64 { seed = seed &* 6364136223846793005 &+ 1442695040888963407; return (seed >> 33) % n }
        var cache = UniqueIdCache(availableMemory: { 1 << 40 })
        var old: [String: [String: String]] = [:]
        for _ in 0..<20000 {
            let scope = "s\(rnd(3))", uid = "u\(rnd(40))", rid = "r\(rnd(25))", what = rnd(10)
            if what < 5 {
                cache.set(scope, uid, rid)
                old[scope, default: [:]][uid] = rid
            } else if what < 8 {
                let rids: Set = [rid, "r\(rnd(25))"]
                cache.forgetRecords(scope, rids)
                old[scope] = old[scope]?.filter { !rids.contains($0.value) }
            } else {
                cache.remove(scope, uid)
                old[scope]?[uid] = nil
            }
            XCTAssertEqual(cache.get(scope, uid), old[scope]?[uid])
        }
        XCTAssertEqual(cache.count, old.values.reduce(0) { $0 + $1.count })
        cache.removeAll()
        XCTAssertEqual(cache.count, 0)
        XCTAssertEqual(cache.total, 0)
    }

    func testStaysWithinItsPartAndDropsTheOldest() {
        var cache = UniqueIdCache(availableMemory: { 100 << 20 })
        cache.set("old", "a", "r")
        for i in 0..<20000 { cache.set("s", "src::folder/file \(i)", "record\(i)") }
        XCTAssertLessThanOrEqual(cache.total, 1 << 20)
        XCTAssertGreaterThan(cache.count, 1000)
        XCTAssertNil(cache.get("old", "a"))
        XCTAssertNil(cache.get("s", "src::folder/file 0"))
        XCTAssertEqual(cache.get("s", "src::folder/file 19999"), "record19999")
    }

    func testNoSlowerWhenLarge() {
        var cache = UniqueIdCache(availableMemory: { 1 << 40 })
        for i in 0..<50000 { cache.set("s", "file \(i)", "record\(i)") }
        let start = Date()
        for i in 0..<100 {
            cache.forgetRecords("s", ["new\(i)"])
            cache.set("s", "n\(i)", "new\(i)")
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 0.1)
    }

    func testMemoryIsEstimated() {
        XCTAssertGreaterThan(UniqueIdCache.freeMemory(), 10 << 20)
    }
}
