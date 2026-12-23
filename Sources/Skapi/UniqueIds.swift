import Foundation
#if (os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)) && !targetEnvironment(macCatalyst)
import os
#endif

/// The unique_id -> record_id cache, per scope ("service/owner").
///
/// It used to gain an entry for every record with a unique_id and lose none, and dropping the ids a
/// record had before meant walking all of it, for every record posted or deleted: a program that
/// posts for days became slower with every record. Now an index by record_id finds a record's ids at
/// once, and the cache takes a small part of the memory that is free, dropping the ids it cached
/// longest ago when it has grown past that. Dropping one is always safe: an id that is not cached
/// goes to the backend to resolve. Mirrors skapi-js src/utils/unique_ids.ts.
///
/// Used by the Skapi actor alone, so it needs no lock.
struct UniqueIdCache {
    private struct Entry {
        let recordId: String
        /// Grows with every write: the lowest was cached longest ago.
        let written: Int
    }

    private struct Scope {
        var ids: [String: Entry] = [:]
        var ofRecord: [String: Set<String>] = [:]
        var bytes = 0
        var written = 0
    }

    /// The part of the free memory the cache may take: one hundredth.
    private static let memoryPart = 100
    private static let leastBudget = 256 * 1024
    /// The free memory is looked at again after this many new ids.
    private static let writesPerCheck = 1000
    /// The dictionary entries, the set and the string headers of one id, beside its letters.
    private static let entryBytes = 300

    private let availableMemory: () -> Int
    private var scopes: [String: Scope] = [:]
    private(set) var total = 0
    private var writes = 0
    private var budget = -1

    init(availableMemory: @escaping () -> Int = UniqueIdCache.freeMemory) {
        self.availableMemory = availableMemory
    }

    var count: Int { scopes.values.reduce(0) { $0 + $1.ids.count } }

    func get(_ scope: String, _ uniqueId: String) -> String? { scopes[scope]?.ids[uniqueId]?.recordId }

    mutating func set(_ scope: String, _ uniqueId: String, _ recordId: String) {
        remove(scope, uniqueId)
        writes += 1
        let size = Self.size(uniqueId, recordId)
        scopes[scope, default: Scope()].ids[uniqueId] = Entry(recordId: recordId, written: writes)
        scopes[scope]!.ofRecord[recordId, default: []].insert(uniqueId)
        scopes[scope]!.bytes += size
        scopes[scope]!.written = writes
        total += size
        if budget < 0 || writes % Self.writesPerCheck == 0 {
            budget = max(Self.leastBudget, availableMemory() / Self.memoryPart)
        }
        if total > budget { shrink(to: budget / 4 * 3, last: scope) }
    }

    mutating func remove(_ scope: String, _ uniqueId: String) {
        guard let entry = scopes[scope]?.ids.removeValue(forKey: uniqueId) else { return }
        scopes[scope]!.ofRecord[entry.recordId]?.remove(uniqueId)
        if scopes[scope]!.ofRecord[entry.recordId]?.isEmpty == true { scopes[scope]!.ofRecord[entry.recordId] = nil }
        let size = Self.size(uniqueId, entry.recordId)
        scopes[scope]!.bytes -= size
        total -= size
    }

    /// Drops every unique_id that points at one of these records (renamed or deleted).
    mutating func forgetRecords(_ scope: String, _ recordIds: Set<String>) {
        for recordId in recordIds {
            guard let ids = scopes[scope]?.ofRecord[recordId] else { continue }
            for uniqueId in ids { remove(scope, uniqueId) }
        }
    }

    mutating func removeAll() {
        scopes.removeAll()
        total = 0
    }

    /// Drops the oldest ids, whole scopes first.
    private mutating func shrink(to most: Int, last: String) {
        for (name, scope) in scopes.filter({ $0.key != last }).sorted(by: { $0.value.written < $1.value.written }) {
            if total <= most { return }
            scopes[name] = nil
            total -= scope.bytes
        }
        guard total > most, let ids = scopes[last]?.ids else { return }
        for (uniqueId, _) in ids.sorted(by: { $0.value.written < $1.value.written }) {
            if total <= most { return }
            remove(last, uniqueId)
        }
    }

    private static func size(_ uniqueId: String, _ recordId: String) -> Int {
        entryBytes + uniqueId.utf8.count + recordId.utf8.count
    }

    /// An estimate of the memory this program can still take, in bytes.
    static func freeMemory() -> Int {
        #if (os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)) && !targetEnvironment(macCatalyst)
        // What the system lets this app take before it ends it.
        let left = os_proc_available_memory()
        if left > 0 { return left }
        #elseif os(Linux)
        if let text = try? String(contentsOfFile: "/proc/meminfo", encoding: .utf8),
           let line = text.split(separator: "\n").first(where: { $0.hasPrefix("MemAvailable:") }),
           let kb = Int(line.split(separator: " ").dropFirst().first ?? "") {
            return kb * 1024
        }
        #endif
        // macOS tells what is installed, not what is free: a quarter of it.
        return Int(clamping: ProcessInfo.processInfo.physicalMemory / 4)
    }
}
