import AppKit
import ApplicationServices
import CryptoKit
import Darwin
import Foundation

struct Failure: Error { let code: String; let detail: String }
let start = ProcessInfo.processInfo.systemUptime
var deadline = start + 20.0
var receiptFD: Int32 = -1
var receiptPath = ""
var mutated = false
var sendClaimed = false
var approvalClaimed = false
var cancelClaimed = false
var isApprovalOperation = false
var navigationAttempted = false
var operationStage: String?
var isUnsentInspection = false
var observedAvailableModels: [String]? = nil
func fail(_ code: String, _ detail: String) throws -> Never { throw Failure(code: code, detail: detail) }
func check() throws { if ProcessInfo.processInfo.systemUptime >= deadline { try fail("timeout", "Operation exceeded its deadline") } }
func digest(_ s: String) -> String { SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }
func json(_ o: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .prettyPrinted]) }
func emit(_ o: [String: Any]) { if let d = try? json(o) { print(String(decoding: d, as: UTF8.self)) } }
func writeReceipt(_ o: [String: Any]) throws {
    let data = try json(o)
    guard lseek(receiptFD, 0, SEEK_SET) >= 0, ftruncate(receiptFD, 0) == 0 else { try fail("receipt_write_failed", "Could not write reserved receipt; UI may already be changed") }
    let wrote = data.withUnsafeBytes { p -> Bool in
        var offset = 0
        while offset < p.count {
            let n = Darwin.write(receiptFD, p.baseAddress!.advanced(by: offset), p.count - offset)
            if n <= 0 { return false }; offset += n
        }
        return true
    }
    guard wrote, fsync(receiptFD) == 0 else { try fail("receipt_write_failed", "Could not write reserved receipt; UI may already be changed") }
}
func get(_ e: AXUIElement, _ key: String) throws -> CFTypeRef? {
    try check(); var v: CFTypeRef?
    let rc = AXUIElementCopyAttributeValue(e, key as CFString, &v)
    if rc == .cannotComplete { try fail("ax_unresponsive", "Gemini did not answer an Accessibility request") }
    return rc == .success ? v : nil
}
func str(_ e: AXUIElement, _ key: String) throws -> String { try get(e, key) as? String ?? "" }
func value(_ e: AXUIElement) throws -> String { guard let s = try get(e, "AXValue") as? String else { try fail("prompt_unreadable", "Composer value could not be read") }; return s }
func element(_ v: CFTypeRef?) -> AXUIElement? { guard let v = v, CFGetTypeID(v) == AXUIElementGetTypeID() else { return nil }; return (v as! AXUIElement) }
struct Node { let e: AXUIElement; let role: String; let id: String; let label: String; let selected: Bool?; let enabled: Bool }
func tree(_ root: AXUIElement) throws -> [Node] {
    var nodes: [Node] = []; var count = 0
    func walk(_ e: AXUIElement, _ depth: Int) throws {
        try check(); count += 1
        if count > 1200 || depth > 18 { try fail("ax_tree_limit", "Visible control tree exceeded traversal limits") }
        let role = try str(e, "AXRole")
        if ["AXOutline", "AXList", "AXRow", "AXStaticText"].contains(role) { return }
        let id = try str(e, "AXIdentifier")
        let description = try str(e, "AXDescription"), title = try str(e, "AXTitle")
        nodes.append(Node(e:e, role:role, id:id, label:description.isEmpty ? title : description,
                          selected:try get(e,"AXSelected") as? Bool, enabled:try get(e,"AXEnabled") as? Bool ?? true))
        for c in try get(e, "AXChildren") as? [AXUIElement] ?? [] { try walk(c, depth + 1) }
    }
    try walk(root, 0); return nodes
}
func only(_ nodes: [Node], _ detail: String, _ matches: (Node) -> Bool) throws -> Node {
    let found = nodes.filter(matches)
    guard found.count == 1 else { try fail(found.isEmpty ? "control_missing" : "control_ambiguous", detail) }
    return found[0]
}
func mode(_ nodes: [Node]) throws -> String {
    let task = try only(nodes, "Expected one Task toggle") { $0.id == "chat-input-mode-assign" }
    let ask = try only(nodes, "Expected one Chat toggle") { $0.id == "chat-input-mode-ask" }
    if task.selected == true && ask.selected != true { return "Task" }
    if ask.selected == true && task.selected != true { return "Chat" }
    try fail("selection_unreadable", "Mode selection is ambiguous or unavailable")
}
func delay() throws {
    try check()
    let interval = min(0.08, max(0, deadline - ProcessInfo.processInfo.systemUptime))
    RunLoop.current.run(until: Date(timeIntervalSinceNow:interval))
}
func press(_ node: Node) throws -> Bool {
    try check(); guard node.enabled else { try fail("control_disabled", "Requested control is disabled") }
    mutated = true
    let rc = AXUIElementPerformAction(node.e, kAXPressAction as CFString)
    if rc == .success { return false }
    if rc == .cannotComplete { return true }
    try fail("ax_action_failed", "Accessibility action failed; UI state may have changed")
}
func setText(_ e: AXUIElement, _ text: String) throws {
    try check(); var settable: DarwinBoolean = false
    guard AXUIElementIsAttributeSettable(e, kAXValueAttribute as CFString, &settable) == .success, settable.boolValue else { try fail("prompt_not_settable", "Composer does not expose AXValue writing") }
    mutated = true
    guard AXUIElementSetAttributeValue(e, kAXValueAttribute as CFString, text as CFString) == .success else { try fail("prompt_set_failed", "Composer write failed; UI state may have changed") }
}
let modelOrder = ["Hydrogen", "Neon", "Carbon"]
let models = ["Hydrogen": "日常帮助、4 Hydrogen", "Neon": "更深入的分析、4 Neon", "Carbon": "代码和复杂工作、4 Carbon"]
func selectorModel(_ label: String) -> String? {
    for name in modelOrder where label == "\(name)，选择模型" { return name }
    return nil
}
func modelMenuName(_ label: String) -> String? {
    for name in modelOrder where label.hasSuffix("、4 \(name)") || label == "4 \(name)" { return name }
    return nil
}
func readPrompt(_ path: String) throws -> String {
    try check()
    let fd = Darwin.open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
    guard fd >= 0 else { try fail("invalid_prompt", "Prompt must be a readable regular UTF-8 file") }
    defer { close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size <= 131072 else { try fail("invalid_prompt", "Prompt must be a regular file no larger than 128 KiB") }
    var data = Data(); var buffer = [UInt8](repeating: 0, count: 8192)
    while true {
        try check()
        let n = Darwin.read(fd, &buffer, min(buffer.count, 131073 - data.count))
        guard n >= 0 else { try fail("invalid_prompt", "Prompt file could not be read") }
        if n == 0 { break }
        data.append(contentsOf: buffer.prefix(n))
        guard data.count <= 131072 else { try fail("invalid_prompt", "Prompt exceeds 128 KiB") }
    }
    try check()
    guard let text = String(data: data, encoding: .utf8), !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { try fail("invalid_prompt", "Prompt must contain nonempty UTF-8 text") }
    return text
}
func readPrivateJSON(_ path: String) throws -> (Data, [String: Any]) {
    try check()
    let fd = Darwin.open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
    guard fd >= 0 else { try fail("invalid_receipt", "Receipt must be a private regular file") }
    defer { close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(), info.st_nlink == 1, (info.st_mode & 0o077) == 0, info.st_size > 0, info.st_size <= 16384 else { try fail("invalid_receipt", "Receipt must be private and no larger than 16 KiB") }
    var data = Data(), buffer = [UInt8](repeating: 0, count: 4096)
    while true {
        try check()
        let n = Darwin.read(fd, &buffer, min(buffer.count, 16385 - data.count))
        guard n >= 0 else { try fail("invalid_receipt", "Receipt could not be read") }
        if n == 0 { break }
        data.append(contentsOf: buffer.prefix(n))
        guard data.count <= 16384 else { try fail("invalid_receipt", "Receipt exceeds size limit") }
    }
    guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { try fail("invalid_receipt", "Receipt JSON is invalid") }
    return (data, obj)
}
func acquireLock() throws {
    let lockPath = "/private/tmp/gemini-task-\(getuid()).lock"
    let lock = Darwin.open(lockPath, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
    guard lock >= 0 else { try fail("lock_unavailable", "Could not open operation lock") }
    var info = stat()
    guard fstat(lock, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(), info.st_nlink == 1, flock(lock, LOCK_EX | LOCK_NB) == 0 else { close(lock); try fail("operation_locked", "Another operation is running or the lock is unsafe") }
    // Keep this descriptor open until process exit.
}
func reserveSend(_ path: String, receiptHash: String) throws {
    try check()
    let fd = Darwin.open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { try fail("send_already_attempted", "Send marker exists or cannot be reserved; do not retry blindly") }
    sendClaimed = true
    defer { close(fd) }
    let data = try json(["state":"send_attempt_reserved", "receipt_sha256":receiptHash])
    guard fchmod(fd, 0o600) == 0 else { try fail("send_marker_failed", "Could not protect send marker") }
    let success = data.withUnsafeBytes { p -> Bool in
        var offset = 0
        while offset < p.count {
            let n = Darwin.write(fd, p.baseAddress!.advanced(by: offset), p.count - offset)
            if n <= 0 { return false }; offset += n
        }
        return true
    }
    guard success, fsync(fd) == 0 else { try fail("send_marker_failed", "Could not persist send marker") }
    let dir = URL(fileURLWithPath:path).deletingLastPathComponent().path
    let parent = Darwin.open(dir, O_RDONLY)
    guard parent >= 0 else { try fail("send_marker_failed", "Could not open marker directory") }
    defer { close(parent) }
    guard fsync(parent) == 0 else { try fail("send_marker_failed", "Could not persist marker directory") }
}
func markSubmissionObserved(_ path: String, receiptHash: String) throws {
    let (_, marker) = try readPrivateJSON(path)
    guard marker["state"] as? String == "send_attempt_reserved", marker["receipt_sha256"] as? String == receiptHash else { try fail("send_marker_failed", "Send marker no longer matches receipt") }
    let fd = Darwin.open(path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK)
    guard fd >= 0 else { try fail("send_marker_failed", "Could not update send marker") }
    defer { close(fd) }
    var info = stat()
    guard fstat(fd,&info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(), info.st_nlink == 1, (info.st_mode & 0o077) == 0 else { try fail("send_marker_failed", "Send marker is unsafe") }
    let data = try json(["state":"submission_observed", "receipt_sha256":receiptHash])
    guard ftruncate(fd,0) == 0 else { try fail("send_marker_failed", "Could not update send marker") }
    let success = data.withUnsafeBytes { p -> Bool in
        var offset = 0
        while offset < p.count {
            let n = Darwin.write(fd,p.baseAddress!.advanced(by:offset),p.count-offset)
            if n <= 0 { return false }; offset += n
        }
        return true
    }
    guard success, fsync(fd) == 0 else { try fail("send_marker_failed", "Could not persist send marker") }
}
func writePrivateSnapshot(_ path: String, data: Data) throws {
    guard path.hasPrefix("/"), !path.split(separator:"/",omittingEmptySubsequences:false).contains(".."), data.count <= 8*1024*1024 else { try fail("snapshot_unavailable", "Invalid private snapshot destination") }
    let url = URL(fileURLWithPath:path), name = url.lastPathComponent
    guard !name.isEmpty, name != ".", name != ".." else { try fail("snapshot_unavailable", "Invalid private snapshot destination") }
    let dir = Darwin.open(url.deletingLastPathComponent().path, O_RDONLY | O_NOFOLLOW)
    guard dir >= 0 else { try fail("snapshot_unavailable", "Private snapshot directory unavailable") }
    defer { close(dir) }
    var info = stat()
    guard fstat(dir,&info) == 0, (info.st_mode & S_IFMT) == S_IFDIR, info.st_uid == getuid(), (info.st_mode & 0o777) == 0o700 else { try fail("snapshot_unavailable", "Snapshot directory must be private") }
    let fd = openat(dir,name,O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,0o600)
    guard fd >= 0 else { try fail("snapshot_unavailable", "Private snapshot cannot be created") }
    var complete = false
    defer { close(fd); if !complete { _ = unlinkat(dir,name,0) } }
    guard fchmod(fd,0o600) == 0 else { try fail("snapshot_unavailable", "Could not protect private snapshot") }
    let success = data.withUnsafeBytes { p -> Bool in
        var offset = 0
        while offset < p.count {
            let n = Darwin.write(fd,p.baseAddress!.advanced(by:offset),p.count-offset)
            if n <= 0 { return false }; offset += n
        }
        return true
    }
    guard success, fsync(fd) == 0, fsync(dir) == 0 else { try fail("snapshot_unavailable", "Could not persist private snapshot") }
    complete = true
}
// JSONSerialization accepts duplicate keys; reject them at every nesting level first.
func rejectDuplicateJSONKeys(_ data:Data) throws {
    let b = [UInt8](data); var i = 0, nodes = 0
    func whitespace() { while i < b.count && [9,10,13,32].contains(b[i]) { i += 1 } }
    func string() throws -> String {
        guard i < b.count, b[i] == 34 else { try fail("attestation_invalid", "Invalid JSON string") }
        let start = i; i += 1; var escaped = false
        while i < b.count {
            let c = b[i]; i += 1
            if escaped { escaped = false; continue }
            if c == 92 { escaped = true; continue }
            if c == 34 {
                let wrapper = Data([91] + b[start..<i] + [93])
                guard let values = try? JSONSerialization.jsonObject(with:wrapper) as? [String], values.count == 1 else { try fail("attestation_invalid", "Invalid JSON string") }
                return values[0]
            }
            if c < 32 { try fail("attestation_invalid", "Invalid JSON string") }
        }
        try fail("attestation_invalid", "Invalid JSON string")
    }
    func value(_ depth:Int) throws {
        whitespace(); nodes += 1
        guard depth <= 12, nodes <= 5000, i < b.count else { try fail("attestation_invalid", "JSON limits exceeded") }
        if b[i] == 123 {
            i += 1; whitespace(); var keys = Set<String>()
            if i < b.count && b[i] == 125 { i += 1; return }
            while true {
                whitespace(); let key = try string(); guard keys.insert(key).inserted else { try fail("attestation_invalid", "Duplicate JSON key") }
                whitespace(); guard i < b.count, b[i] == 58 else { try fail("attestation_invalid", "Invalid JSON object") }; i += 1
                try value(depth+1); whitespace(); guard i < b.count else { try fail("attestation_invalid", "Invalid JSON object") }
                if b[i] == 125 { i += 1; return }; guard b[i] == 44 else { try fail("attestation_invalid", "Invalid JSON object") }; i += 1
            }
        } else if b[i] == 91 {
            i += 1; whitespace(); if i < b.count && b[i] == 93 { i += 1; return }
            while true { try value(depth+1); whitespace(); guard i < b.count else { try fail("attestation_invalid", "Invalid JSON array") }; if b[i] == 93 { i += 1; return }; guard b[i] == 44 else { try fail("attestation_invalid", "Invalid JSON array") }; i += 1 }
        } else if b[i] == 34 { _ = try string() }
        else { let start = i; while i < b.count && ![9,10,13,32,44,93,125].contains(b[i]) { i += 1 }; guard i > start else { try fail("attestation_invalid", "Invalid JSON value") } }
    }
    try value(0); whitespace(); guard i == b.count else { try fail("attestation_invalid", "Invalid JSON trailing bytes") }
}
func readPrivateObject(_ path:String, maxBytes:Int) throws -> (Data,[String:Any]) {
    guard path.hasPrefix("/"), !path.split(separator:"/",omittingEmptySubsequences:false).contains("..") else { try fail("attestation_invalid", "Invalid private path") }
    let parent = Darwin.open(URL(fileURLWithPath:path).deletingLastPathComponent().path,O_RDONLY | O_NOFOLLOW)
    guard parent >= 0 else { try fail("attestation_invalid", "Private directory unavailable") }; defer { close(parent) }
    var info = stat(); guard fstat(parent,&info) == 0, (info.st_mode & S_IFMT) == S_IFDIR, info.st_uid == getuid(), (info.st_mode & 0o777) == 0o700 else { try fail("attestation_invalid", "Private directory is unsafe") }
    let fd = openat(parent,URL(fileURLWithPath:path).lastPathComponent,O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
    guard fd >= 0 else { try fail("attestation_invalid", "Private file unavailable") }; defer { close(fd) }
    guard fstat(fd,&info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(), info.st_nlink == 1, (info.st_mode & 0o777) == 0o600, info.st_size > 0, info.st_size <= maxBytes else { try fail("attestation_invalid", "Private file is unsafe") }
    var data = Data(), buffer = [UInt8](repeating:0,count:8192)
    while true {
        try check(); let n = Darwin.read(fd,&buffer,min(buffer.count,maxBytes+1-data.count))
        guard n >= 0 else { try fail("attestation_invalid", "Private file cannot be read") }; if n == 0 { break }
        data.append(contentsOf:buffer.prefix(n)); guard data.count <= maxBytes else { try fail("attestation_invalid", "Private file too large") }
    }
    try rejectDuplicateJSONKeys(data)
    guard let object = try? JSONSerialization.jsonObject(with:data) as? [String:Any] else { try fail("attestation_invalid", "Private JSON invalid") }
    return (data,object)
}
struct InstallationAttestation {
    let bytes:Data; let hash:String; let canonicalTool:String; let observedLabel:String; let appPID:Int; let expires:Double
}
func jsonBool(_ value:Any?) -> Bool? {
    guard let n = value as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return nil }; return n.boolValue
}
func jsonNumber(_ value:Any?) -> Double? {
    guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }; let d = n.doubleValue; return d.isFinite ? d : nil
}
func guardFile(_ path:String, state:String, expected:String?, capture:Bool = false) throws -> Data? {
    guard path.hasPrefix("/") else { try fail("attestation_guard_invalid", "Guard path invalid") }
    let components = path.split(separator:"/",omittingEmptySubsequences:true).map(String.init)
    guard !components.isEmpty, "/" + components.joined(separator:"/") == path, components.allSatisfy({ $0 != "." && $0 != ".." }) else { try fail("attestation_guard_invalid", "Guard path invalid") }
    var parent = Darwin.open("/",O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    guard parent >= 0 else { try fail("attestation_guard_invalid", "Guard directory unavailable") }; defer { close(parent) }
    for component in components.dropLast() {
        try check(); let next = openat(parent,component,O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard next >= 0 else { try fail("attestation_guard_invalid", "Guard directory unavailable") }; close(parent); parent = next
    }
    let name = components.last!
    if state == "absent" {
        var info = stat(); errno = 0
        guard fstatat(parent,name,&info,AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT, expected == nil else { try fail("attestation_guard_changed", "Guard state changed") }
        return nil
    }
    guard state == "present", let expected = expected, expected.range(of:"^[0-9a-f]{64}$",options:.regularExpression) != nil else { try fail("attestation_invalid", "Guard schema invalid") }
    let fd = openat(parent,name,O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
    guard fd >= 0 else { try fail("attestation_guard_changed", "Guard file unavailable") }; defer { close(fd) }
    var before = stat(); guard fstat(fd,&before) == 0, (before.st_mode & S_IFMT) == S_IFREG, before.st_uid == getuid() || before.st_uid == 0 else { try fail("attestation_guard_invalid", "Guard file unsafe") }
    guard before.st_nlink == 1, (before.st_mode & 0o022) == 0, before.st_size >= 0, before.st_size <= 64*1024*1024, !capture || before.st_size <= 4096 else { try fail("attestation_guard_invalid", "Guard file unsafe") }
    var sha = SHA256(), bytes = 0, captured = Data(), buffer = [UInt8](repeating:0,count:65536)
    while true {
        try check(); let n = Darwin.read(fd,&buffer,buffer.count)
        guard n >= 0 else { try fail("attestation_guard_changed", "Guard file cannot be read") }; if n == 0 { break }
        bytes += n; guard bytes <= 64*1024*1024, !capture || bytes <= 4096 else { try fail("attestation_guard_invalid", "Guard file too large") }
        let chunk = Data(buffer.prefix(n)); sha.update(data:chunk); if capture { captured.append(chunk) }
    }
    var after = stat(); guard fstat(fd,&after) == 0, before.st_dev == after.st_dev, before.st_ino == after.st_ino, before.st_size == after.st_size, before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec, before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec, bytes == after.st_size else { try fail("attestation_guard_changed", "Guard changed during read") }
    guard sha.finalize().map({String(format:"%02x",$0)}).joined() == expected else { try fail("attestation_guard_changed", "Guard digest changed") }
    return capture ? captured : nil
}
func readAttestation(_ path:String, expectedHash:String, receiptPID:Int) throws -> InstallationAttestation {
    guard expectedHash.range(of:"^[0-9a-f]{64}$",options:.regularExpression) != nil else { try fail("attestation_invalid", "Attestation digest invalid") }
    let (bytes,record) = try readPrivateObject(path,maxBytes:131072)
    let actualHash = SHA256.hash(data:bytes).map {String(format:"%02x",$0)}.joined()
    guard actualHash == expectedHash else { try fail("attestation_invalid", "Attestation digest mismatch") }
    let keys:Set<String> = ["version","provenance_basis","server_observed","installation_id","canonical_tool","observed_label","app_pid","app_version","issued_at_unix","expires_at_unix","catalog_complete","guards"]
    let now = Date().timeIntervalSince1970
    let version = jsonNumber(record["version"])
    let pidValid: Bool
    if version == 1 {
        pidValid = (jsonNumber(record["app_pid"]) == Double(receiptPID))
    } else if version == 2 {
        pidValid = (record["app_pid"] is NSNull) || (jsonNumber(record["app_pid"]) == Double(receiptPID))
    } else {
        pidValid = false
    }
    let resolvedExpires: Double
    if let issued = jsonNumber(record["issued_at_unix"]), issued <= now {
        if version == 1 {
            guard let exp = jsonNumber(record["expires_at_unix"]), exp > now, exp > issued, exp - issued <= 900 else {
                try fail("attestation_invalid", "Attestation schema or expiry invalid")
            }
            resolvedExpires = exp
        } else if version == 2 {
            if record["expires_at_unix"] is NSNull {
                resolvedExpires = Double.infinity
            } else if let exp = jsonNumber(record["expires_at_unix"]), exp > now, exp > issued {
                resolvedExpires = exp
            } else {
                try fail("attestation_invalid", "Attestation schema or expiry invalid")
            }
        } else {
            try fail("attestation_invalid", "Attestation schema or expiry invalid")
        }
    } else {
        try fail("attestation_invalid", "Attestation schema or expiry invalid")
    }
    guard Set(record.keys) == keys, version == 1 || version == 2, record["provenance_basis"] as? String == "randomized_installation_tool", jsonBool(record["server_observed"]) == false, jsonBool(record["catalog_complete"]) == false,
          let id = record["installation_id"] as? String, id.range(of:"^[0-9a-f]{32}$",options:.regularExpression) != nil,
          let tool = record["canonical_tool"] as? String, tool == "gwmcp_\(id)_write",
          let label = record["observed_label"] as? String, !label.isEmpty, label.utf8.count <= 512, label.lowercased().contains(id), label != "要运行“Workspace Write”吗？",
          pidValid, receiptPID > 0, record["app_version"] as? String == "1.150.3.1601",
          let guards = record["guards"] as? [[String:Any]], (5...64).contains(guards.count) else { try fail("attestation_invalid", "Attestation schema or expiry invalid") }
    let roles:Set<String> = ["worker_config","worker_module","native_registry","native_registry_wal","import_config"]
    var seenRoles = Set<String>(), seenPaths = Set<String>(), registryPaths = Set<String>(), walPaths = Set<String>(), configVerified = false, moduleVerified = false
    for item in guards {
        guard Set(item.keys) == Set(["role","path","state","sha256"]), let role = item["role"] as? String, roles.contains(role), let guardPath = item["path"] as? String, seenPaths.insert(guardPath).inserted,
              let state = item["state"] as? String else { try fail("attestation_invalid", "Guard schema invalid") }
        seenRoles.insert(role)
        if role == "native_registry" { registryPaths.insert(guardPath) }
        if role == "native_registry_wal" { walPaths.insert(guardPath) }
        let expected = item["sha256"] as? String
        if state == "absent" { guard item["sha256"] is NSNull, role != "worker_config", role != "worker_module" else { try fail("attestation_invalid", "Guard schema invalid") } }
        if role == "worker_config" {
            guard state == "present", guardPath.hasSuffix("/control/installation-tool.json"), let configData = try guardFile(guardPath,state:state,expected:expected,capture:true) else { try fail("attestation_invalid", "Worker configuration unverified") }
            try rejectDuplicateJSONKeys(configData)
            guard let cfg = try? JSONSerialization.jsonObject(with:configData) as? [String:Any], Set(cfg.keys) == Set(["version","installation_id","canonical_tool"]), jsonNumber(cfg["version"]) == 1, cfg["installation_id"] as? String == id, cfg["canonical_tool"] as? String == tool else { try fail("attestation_invalid", "Worker configuration unverified") }
            configVerified = true
        } else {
            _ = try guardFile(guardPath,state:state,expected:expected)
            if role == "worker_module", state == "present", guardPath.hasSuffix("/gemini_workspace_mcp/persistent.py") { moduleVerified = true }
        }
    }
    guard roles.isSubset(of:seenRoles), registryPaths.allSatisfy({ walPaths.contains($0 + "-wal") }), configVerified, moduleVerified else { try fail("attestation_invalid", "Required guards unavailable") }
    return InstallationAttestation(bytes:bytes,hash:actualHash,canonicalTool:tool,observedLabel:label,appPID:receiptPID,expires:resolvedExpires)
}
struct ApprovalLease { let bytes:Data; let approvalID:String; let cardHash:String; let snapshotHash:String; let attestationHash:String; let expires:Double }
func readApprovalLease(_ path:String, receiptID:String, promptHash:String, attestationHash:String) throws -> ApprovalLease {
    let parent = URL(fileURLWithPath:path).deletingLastPathComponent().path
    let dir = Darwin.open(parent,O_RDONLY | O_NOFOLLOW)
    guard dir >= 0 else { try fail("approval_lease_invalid", "Private authorization directory unavailable") }
    defer { close(dir) }
    var info = stat()
    guard fstat(dir,&info) == 0, (info.st_mode & S_IFMT) == S_IFDIR, info.st_uid == getuid(), (info.st_mode & 0o777) == 0o700 else { try fail("approval_lease_invalid", "Authorization directory must be private") }
    let (bytes,record) = try readPrivateJSON(path)
    let keys:Set<String> = ["version","decision","approval_id","task_id","receipt_id","prompt_sha256","card_sha256","snapshot_sha256","attestation_sha256","issued_at_unix","expires_at_unix"]
    guard Set(record.keys) == keys, let text = String(data:bytes,encoding:.utf8), !text.contains("\\") else { try fail("approval_lease_invalid", "Authorization schema invalid") }
    // Require each literal top-level schema key exactly once. Escaped keys and duplicates fail closed.
    for key in keys {
        let pattern = "\"" + key + "\"\\s*:"
        guard (try? NSRegularExpression(pattern:pattern).numberOfMatches(in:text,range:NSRange(text.startIndex...,in:text))) == 1 else { try fail("approval_lease_invalid", "Authorization schema invalid") }
    }
    func number(_ key:String) -> Double? {
        guard let n = record[key] as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let value = n.doubleValue; return value.isFinite ? value : nil
    }
    let now = Date().timeIntervalSince1970
    guard number("version") == 2, record["decision"] as? String == "allow_once",
          let id = record["approval_id"] as? String, UUID(uuidString:id) != nil,
          let task = record["task_id"] as? String, task.range(of:"^host-[A-Za-z0-9_-]{1,100}$",options:.regularExpression) != nil,
          record["receipt_id"] as? String == receiptID, record["prompt_sha256"] as? String == promptHash, record["attestation_sha256"] as? String == attestationHash,
          let card = record["card_sha256"] as? String, card.range(of:"^[0-9a-f]{64}$",options:.regularExpression) != nil,
          let snapshot = record["snapshot_sha256"] as? String, snapshot.range(of:"^[0-9a-f]{64}$",options:.regularExpression) != nil,
          let issued = number("issued_at_unix"), let expires = number("expires_at_unix"),
          issued <= now, expires > now, expires > issued, expires - issued <= 5 else { try fail("approval_lease_invalid", "Authorization is invalid or expired") }
    return ApprovalLease(bytes:bytes,approvalID:id,cardHash:card,snapshotHash:snapshot,attestationHash:attestationHash,expires:expires)
}
func reserveApproval(_ receiptID:String,_ cardHash:String) throws {
    try check()
    let path = "/private/tmp/gemini-task-approval-\(getuid())-\(receiptID)-\(cardHash).attempt"
    let fd = Darwin.open(path,O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,0o600)
    guard fd >= 0 else { try fail("approval_already_attempted", "Approval may already have been attempted") }
    approvalClaimed = true
    defer { close(fd) }
    guard fchmod(fd,0o600) == 0 else { try fail("approval_marker_failed", "Could not protect approval attempt marker") }
    let data = try json(["state":"approval_attempt_reserved","receipt_id":receiptID,"card_sha256":cardHash])
    let success = data.withUnsafeBytes { p -> Bool in
        var offset = 0
        while offset < p.count {
            let n = Darwin.write(fd,p.baseAddress!.advanced(by:offset),p.count-offset)
            if n <= 0 { return false }; offset += n
        }
        return true
    }
    guard success, fsync(fd) == 0 else { try fail("approval_marker_failed", "Could not persist approval attempt marker") }
    let parent = Darwin.open("/private/tmp",O_RDONLY | O_NOFOLLOW)
    guard parent >= 0 else { try fail("approval_marker_failed", "Could not open marker directory") }
    defer { close(parent) }
    guard fsync(parent) == 0 else { try fail("approval_marker_failed", "Could not persist marker directory") }
}
func reserveCancel(_ receiptID:String,_ cardHash:String) throws {
    try check()
    let path = "/private/tmp/gemini-task-cancel-\(getuid())-\(receiptID)-\(cardHash).attempt"
    let fd = Darwin.open(path,O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,0o600)
    guard fd >= 0 else { try fail("cancel_already_attempted", "Cancellation may already have been attempted") }
    cancelClaimed = true
    defer { close(fd) }
    guard fchmod(fd,0o600) == 0 else { try fail("cancel_marker_failed", "Could not protect cancellation attempt marker") }
    let data = try json(["state":"cancel_attempt_reserved","receipt_id":receiptID,"card_sha256":cardHash])
    let success = data.withUnsafeBytes { p -> Bool in
        var offset = 0
        while offset < p.count {
            let n = Darwin.write(fd,p.baseAddress!.advanced(by:offset),p.count-offset)
            if n <= 0 { return false }; offset += n
        }
        return true
    }
    guard success, fsync(fd) == 0 else { try fail("cancel_marker_failed", "Could not persist cancellation attempt marker") }
    let parent = Darwin.open("/private/tmp",O_RDONLY | O_NOFOLLOW)
    guard parent >= 0 else { try fail("cancel_marker_failed", "Could not open marker directory") }
    defer { close(parent) }
    guard fsync(parent) == 0 else { try fail("cancel_marker_failed", "Could not persist marker directory") }
}
func verifiedCardDigest(attestation:InstallationAttestation, label:String, raw:String) throws -> String {
    let stable:[String:Any] = ["version":2,"observed_label":label,"canonical_tool":attestation.canonicalTool,"provenance_basis":"randomized_installation_tool","server_observed":false,"attestation_sha256":attestation.hash,"raw_details":raw,"group_role":"AXGroup","heading_role":"AXHeading","details_role":"AXScrollArea/AXStaticText","allow_id":"tab_stop_允许","cancel_id":"tab_stop_取消"]
    let data = try json(stable)
    return SHA256.hash(data:data).map { String(format:"%02x",$0) }.joined()
}
func verifiedSnapshotData(receiptID:String,promptHash:String,attestation:InstallationAttestation,label:String,raw:String,cardHash:String) throws -> Data {
    return try json(["version":2,"state":"pending","identity_verified":true,"receipt_id":receiptID,"prompt_sha256":promptHash,"message_binding":"latest_unique_user_message","server_observed":false,"provenance_basis":"randomized_installation_tool","canonical_tool":attestation.canonicalTool,"observed_label":label,"attestation_sha256":attestation.hash,"card_sha256":cardHash,"raw_details":raw])
}
func verifyDetailsText(_ raw:String) throws {
    guard !raw.isEmpty, raw.utf8.count <= 16384, !raw.contains("…"), !raw.contains("..."), !raw.contains("\0"), !raw.contains("\r") else { try fail("approval_details_unverified", "Confirmation details exceed supported format") }
    let tokens = ["Capability: ","\nContent: ","\nExpected Sha256: ","\nPath: ","\nRoot: ","\nTask Id: "]
    guard raw.hasPrefix(tokens[0]), !raw.hasSuffix("\n") else { try fail("approval_details_unverified", "Confirmation boundaries invalid") }
    var starts:[String.Index] = []
    for token in tokens {
        guard raw.components(separatedBy:token).count == 2, let match = raw.range(of:token) else { try fail("approval_details_unverified", "Confirmation fields ambiguous") }
        starts.append(match.lowerBound)
    }
    guard starts == starts.sorted() else { try fail("approval_details_unverified", "Confirmation field order invalid") }
    let contentStart = raw.index(starts[1],offsetBy:tokens[1].count), contentEnd = starts[2]
    guard contentStart <= contentEnd, raw[contentStart..<contentEnd].utf8.count <= 8192 else { try fail("approval_details_unverified", "Confirmation content exceeds supported size") }
}
func verifyDetails(_ e:AXUIElement, raw:String) throws {
    try verifyDetailsText(raw)
    guard let v = try get(e,"AXVisibleCharacterRange"), CFGetTypeID(v) == AXValueGetTypeID() else { try fail("approval_details_unverified", "Confirmation range unavailable") }
    let ax = unsafeBitCast(v,to:AXValue.self); var range = CFRange()
    guard AXValueGetType(ax) == .cfRange, AXValueGetValue(ax,.cfRange,&range), range.location == 0, range.length == (raw as NSString).length else { try fail("approval_details_unverified", "Confirmation range incomplete") }
}
func classifyUnsentDraft(_ current:Data, expected:Data) throws -> Bool {
    guard !expected.isEmpty, current.isEmpty || current == expected else { try fail("unsent_context_unverified", "Current draft is not the task prompt") }
    return !current.isEmpty
}
func unsentBasisForMode(_ currentMode:String,current:Data) throws -> String {
    switch currentMode {
    case "Chat":
        guard current.isEmpty else { try fail("unsent_context_unverified", "Chat draft is not empty") }
        return "fresh_chat_empty_two_snapshots"
    case "Task": return "fresh_task_no_chips_two_snapshots"
    default: try fail("unsent_context_unverified", "Current mode is unverified")
    }
}
func readUnsentPrompt(_ path:String, taskID:String) throws -> String {
    guard taskID.range(of:"^host-[0-9a-f]{32}$",options:.regularExpression) != nil,
          path.hasPrefix("/"), !path.split(separator:"/",omittingEmptySubsequences:false).contains("..") else { try fail("invalid_unsent_context", "Invalid task or private prompt") }
    let url = URL(fileURLWithPath:path), parent = Darwin.open(url.deletingLastPathComponent().path,O_RDONLY | O_NOFOLLOW)
    guard parent >= 0 else { try fail("invalid_unsent_context", "Private prompt directory unavailable") }; defer { close(parent) }
    var info = stat()
    guard fstat(parent,&info) == 0, (info.st_mode & S_IFMT) == S_IFDIR, info.st_uid == getuid(), (info.st_mode & 0o777) == 0o700 else { try fail("invalid_unsent_context", "Private prompt directory unsafe") }
    let fd = openat(parent,url.lastPathComponent,O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
    guard fd >= 0 else { try fail("invalid_unsent_context", "Private prompt unavailable") }; defer { close(fd) }
    guard fstat(fd,&info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(), info.st_nlink == 1, (info.st_mode & 0o777) == 0o600, info.st_size > 0, info.st_size <= 131072 else { try fail("invalid_unsent_context", "Private prompt unsafe") }
    var data = Data(), buffer = [UInt8](repeating:0,count:8192)
    while true {
        try check(); let n = Darwin.read(fd,&buffer,min(buffer.count,131073-data.count))
        guard n >= 0 else { try fail("invalid_unsent_context", "Private prompt unreadable") }; if n == 0 { break }
        data.append(contentsOf:buffer.prefix(n)); guard data.count <= 131072 else { try fail("invalid_unsent_context", "Private prompt too large") }
    }
    let shortTag = String(taskID.dropFirst(5).prefix(8))
    let legacyPrefix = "This is an authorized native Gemini Task using the persistent gemini-workspace MCP.\n"
    let tagPrefix = "[GWMCP-\(shortTag)] This is an authorized native Gemini Task using the persistent gemini-workspace MCP.\n"
    let titlePrefix = "Task ID: \(shortTag). This task ID is very important and must be set as the conversation title.\n"
    guard let text = String(data:data,encoding:.utf8),
          (text.hasPrefix(titlePrefix) || text.hasPrefix(tagPrefix) || text.hasPrefix(legacyPrefix)) else { try fail("invalid_unsent_context", "Private prompt format invalid") }
    let header = "CONFIDENTIAL PER-TASK AUTHORIZATION (tool arguments only; never repeat in answers, files, or reports):\n"
    let parts = text.components(separatedBy:header)
    guard parts.count == 2, let lineEnd = parts[1].firstIndex(of:"\n") else { try fail("invalid_unsent_context", "Private prompt authorization unavailable") }
    let authorization = String(parts[1][..<lineEnd]), remainder = String(parts[1][lineEnd...])
    guard remainder.hasPrefix("\nEvery tool call below requires those exact task_id and capability arguments in addition to its listed arguments.\n"), let authData = authorization.data(using:.utf8) else { try fail("invalid_unsent_context", "Private prompt authorization invalid") }
    do { try rejectDuplicateJSONKeys(authData) } catch { try fail("invalid_unsent_context", "Private prompt authorization invalid") }
    guard let auth = try? JSONSerialization.jsonObject(with:authData) as? [String:Any], Set(auth.keys) == Set(["task_id","capability"]), auth["task_id"] as? String == taskID,
          let capability = auth["capability"] as? String, capability.range(of:"^[A-Za-z0-9_-]{32,128}$",options:.regularExpression) != nil else { try fail("invalid_unsent_context", "Private prompt task binding invalid") }
    return text
}
// Only inspect structural roles here: sidebar history and message text stay unread.
func uniqueComposerGroup<T>(_ groups:[T], role:(T)throws -> String, children:(T)throws -> [T]) throws -> T {
    guard !groups.isEmpty, groups.count <= 8 else { try fail("observation_unverified", "Main content groups unavailable") }
    var matches:[T] = [], visited = 0
    func count(_ item:T,_ depth:Int) throws -> Int {
        try check(); visited += 1
        guard depth <= 18, visited <= 1200 else { try fail("observation_unverified", "Main content structure exceeds limits") }
        let type = try role(item)
        guard !type.isEmpty, type != "AXWebArea" else { try fail("observation_unverified", "Main content structure unsupported") }
        if type == "AXTextArea" { return 1 }
        if ["AXOutline","AXList","AXRow","AXCell","AXHeading","AXStaticText","AXButton","AXTextField"].contains(type) { return 0 }
        var total = 0
        for child in try children(item) { total += try count(child,depth+1); if total > 1 { return total } }
        return total
    }
    for group in groups {
        let n = try count(group,0)
        guard n <= 1 else { try fail("observation_unverified", "Composer is ambiguous") }
        if n == 1 { matches.append(group) }
    }
    guard matches.count == 1 else { try fail("observation_unverified", "Unique main content container unavailable") }
    return matches[0]
}
func run() throws -> [String: Any] {
    let argv = Array(CommandLine.arguments.dropFirst()), command = argv.first ?? "help"
    isApprovalOperation = ["inspect-approval", "approve", "cancel-approval"].contains(command)
    isUnsentInspection = command == "inspect-unsent"
    if command == "help" || command == "--help" {
        guard argv.count <= 1 else { try fail("invalid_arguments", "help takes no options") }
        return ["ok":true, "commands":["status", "inspect", "inspect-unsent", "new", "prepare", "send", "observe", "inspect-approval", "approve", "cancel-approval", "stop", "help"], "inspect-unsent":"--task-id ID --prompt-file PRIVATE_PROMPT [--timeout 2..45]", "send":"--prompt-file FILE --receipt PREPARED_RECEIPT [--timeout 2..45]", "stop":"--receipt PREPARED_RECEIPT [--timeout 2..45]", "observe":"--prompt-file FILE --receipt PREPARED_RECEIPT [--timeout 2..45]", "inspect-approval":"--receipt FILE --prompt-file FILE --output NEW_PRIVATE_FILE [--attestation-file FILE --attestation-sha256 HASH] [--timeout 2..45]", "approve":"--receipt FILE --prompt-file FILE --approval-file FILE --attestation-file FILE --attestation-sha256 HASH [--timeout 2..45]", "cancel-approval":"--receipt FILE --prompt-file FILE [--timeout 2..45]", "prepare":"--prompt-file FILE --model Hydrogen|Neon|Carbon --receipt FILE [--replace-sha256 HASH] [--timeout 2..45]", "limitations":["macOS Accessibility and accessible target window required", "folder selection unavailable", "native tools read-only not enforced", "send is one attempt only", "fresh Task without chips required", "stop unavailable without conversation identity"]]
    }
    guard ["status", "inspect", "inspect-unsent", "new", "prepare", "send", "observe", "inspect-approval", "approve", "cancel-approval", "stop"].contains(command) else { try fail("invalid_command", "Unknown command") }
    let values: Set<String> = ["--prompt-file", "--model", "--replace-sha256", "--receipt", "--timeout", "--folders", "--output", "--approval-file", "--attestation-file", "--attestation-sha256", "--task-id", "--min-idle-seconds"]
    let flags: Set<String> = ["--require-enforced-read-only", "--allow-background-running", "--auto-activate", "--restore-previous-app"]
    var opts: [String:String] = [:]; var present = Set<String>(); var i = 1
    while i < argv.count {
        let key = argv[i]
        guard !present.contains(key) else { try fail("invalid_arguments", "Duplicate option") }
        present.insert(key)
        if flags.contains(key) { i += 1; continue }
        guard values.contains(key), i + 1 < argv.count, !argv[i + 1].hasPrefix("--") else { try fail("invalid_arguments", "Unknown option or missing value") }
        opts[key] = argv[i + 1]; i += 2
    }
    let uiFlags: Set<String> = ["--min-idle-seconds", "--auto-activate", "--restore-previous-app"]
    let allowed: Set<String> = command == "prepare" ? values.subtracting(["--output", "--approval-file", "--attestation-file", "--attestation-sha256", "--task-id", "--min-idle-seconds"]).union(["--require-enforced-read-only"]) : command == "new" ? Set(["--timeout", "--allow-background-running"]).union(uiFlags) : command == "inspect-unsent" ? ["--task-id", "--prompt-file", "--timeout"] : command == "send" ? Set(["--prompt-file", "--receipt", "--timeout"]).union(uiFlags) : ["observe", "cancel-approval", "stop"].contains(command) ? ["--prompt-file", "--receipt", "--timeout"] : command == "inspect-approval" ? ["--prompt-file", "--receipt", "--output", "--attestation-file", "--attestation-sha256", "--timeout"] : command == "approve" ? ["--prompt-file", "--receipt", "--approval-file", "--attestation-file", "--attestation-sha256", "--timeout"] : ["--timeout"]
    guard present.isSubset(of: allowed) else { try fail("invalid_arguments", "Option not supported for this command") }
    if let s = opts["--timeout"] { guard let t = Double(s), t.isFinite, t >= 2, t <= 45 else { try fail("invalid_timeout", "Use 2..45 seconds") }; deadline = start + t }
    var minIdleSeconds = 0.0
    if let s = opts["--min-idle-seconds"] { guard let v = Double(s), v.isFinite, v >= 0, v <= 300 else { try fail("invalid_arguments", "Use 0..300 seconds for --min-idle-seconds") }; minIdleSeconds = v }
    if present.contains("--require-enforced-read-only") { try fail("enforced_read_only_unavailable", "Native tools cannot be enforced read-only") }
    if present.contains("--folders") { try fail("folder_selection_unavailable", "Folder selection and verification are not implemented") }
    var prompt = "", wanted = ""
    var receipt: [String:Any] = [:], receiptHash = "", markerPath = ""
    var attestation: InstallationAttestation?
    if command == "inspect-unsent" {
        guard let task = opts["--task-id"], let file = opts["--prompt-file"] else { try fail("missing_arguments", "inspect-unsent requires task-id and private prompt") }
        prompt = try readUnsentPrompt(file,taskID:task)
        try acquireLock()
    }
    if command == "prepare" {
        guard let file = opts["--prompt-file"], let model = opts["--model"], let path = opts["--receipt"], !path.isEmpty else { try fail("missing_arguments", "prepare requires prompt-file, model and receipt") }
        guard models[model] != nil else { try fail("invalid_model", "Choose Hydrogen, Neon or Carbon") }; wanted = model
        if let hash = opts["--replace-sha256"] { guard hash.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { try fail("invalid_hash", "Replacement hash must be lowercase SHA-256") } }
        prompt = try readPrompt(file)
        try acquireLock()
        receiptPath = path
        receiptFD = Darwin.open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard receiptFD >= 0 else { try fail("receipt_unavailable", "Choose a new writable receipt destination") }
        guard fchmod(receiptFD, 0o600) == 0 else { try fail("receipt_unavailable", "Could not protect receipt") }
    }
    if command == "new" { try acquireLock() }
    if ["send", "observe", "inspect-approval", "approve", "cancel-approval", "stop"].contains(command) {
        guard let path = opts["--receipt"], !path.isEmpty else { try fail("missing_arguments", "A prepared receipt is required") }
        if ["send", "observe", "inspect-approval", "approve", "cancel-approval"].contains(command) {
            guard let file = opts["--prompt-file"] else { try fail("missing_arguments", "send requires prompt-file and receipt") }
            prompt = try readPrompt(file)
        } else if command == "stop", let file = opts["--prompt-file"] {
            prompt = try readPrompt(file)
        }
        try acquireLock()
        let (bytes, r) = try readPrivateJSON(path); receipt = r
        receiptHash = SHA256.hash(data:bytes).map { String(format:"%02x",$0) }.joined()
        guard r["ok"] as? Bool == true, r["state"] as? String == "prepared", r["submitted"] as? Bool == false,
              r["mode"] as? String == "Task", let model = r["model"] as? String, models[model] != nil,
              let hash = r["prompt_sha256"] as? String, hash.range(of:"^[0-9a-f]{64}$", options:.regularExpression) != nil,
              let length = r["prompt_length"] as? Int, length > 0, length <= 131072,
              r["conversation_context"] as? String == "fresh_task_no_chips_observed",
              let pid = r["pid"] as? Int, pid > 0, let id = r["receipt_id"] as? String, let uuid = UUID(uuidString:id), uuid.uuidString == id, r["version"] as? String == "1.150.3.1601" else { try fail("invalid_receipt", "Receipt is not a valid prepared record") }
        wanted = model
        markerPath = "/private/tmp/gemini-task-send-\(getuid())-\(id).attempt"
        if command == "send" {
            guard digest(prompt) == hash, prompt.utf8.count == length else { try fail("receipt_mismatch", "Prompt does not match prepared receipt") }
            guard !FileManager.default.fileExists(atPath:markerPath) else { try fail("send_already_attempted", "Send marker exists; do not retry blindly") }

        } else if ["observe", "inspect-approval", "approve", "cancel-approval"].contains(command) || (command == "stop" && !prompt.isEmpty) {
            guard digest(prompt) == hash, prompt.utf8.count == length else { try fail("receipt_mismatch", "Prompt does not match prepared receipt") }
            let (_, marker) = try readPrivateJSON(markerPath)
            guard marker["state"] as? String == "submission_observed", marker["receipt_sha256"] as? String == receiptHash else { try fail("submission_unverified", "A successfully observed send marker is required") }
            if command == "inspect-approval" { guard let path = opts["--output"], !path.isEmpty else { try fail("missing_arguments", "A new private output file is required") } }
            if command == "approve" { guard let path = opts["--approval-file"], !path.isEmpty else { try fail("missing_arguments", "A private authorization file is required") } }
            if ["inspect-approval", "approve"].contains(command) {
                let file = opts["--attestation-file"], sha = opts["--attestation-sha256"]
                guard (file == nil) == (sha == nil), command != "approve" || file != nil else { try fail("attestation_invalid", "Attestation file and digest must be supplied together") }
                if let file = file, let sha = sha { attestation = try readAttestation(file,expectedHash:sha,receiptPID:pid) }
            }
        } else {
            try fail("stop_identity_unavailable", "The current task cannot yet be bound to the prepared conversation")
        }
    }
    guard AXIsProcessTrusted() else { try fail("accessibility_permission_required", "Run from an authorized host") }
    if minIdleSeconds > 0 && NSWorkspace.shared.frontmostApplication?.bundleIdentifier == "com.google.GeminiMacOS" {
        let inputEvents: [CGEventType] = [.keyDown, .mouseMoved, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel]
        let idleDeadline = min(deadline - 1.5, start + minIdleSeconds + 5.0)
        while NSWorkspace.shared.frontmostApplication?.bundleIdentifier == "com.google.GeminiMacOS" {
            let idle = inputEvents.map { CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: $0) }.min() ?? 0
            if idle >= minIdleSeconds { break }
            if ProcessInfo.processInfo.systemUptime >= idleDeadline {
                try fail("user_active", "Gemini App is actively being used; waiting for \(Int(minIdleSeconds))s idle")
            }
            Thread.sleep(forTimeInterval: 0.25)
        }
    }
    let autoActivate = present.contains("--auto-activate")
    let previousApp = present.contains("--restore-previous-app") ? NSWorkspace.shared.frontmostApplication : nil
    defer {
        if let prev = previousApp, prev.bundleIdentifier != "com.google.GeminiMacOS", !prev.isTerminated {
            _ = prev.activate(options: [])
        }
    }
    var apps = NSRunningApplication.runningApplications(withBundleIdentifier:"com.google.GeminiMacOS")
    if apps.isEmpty && autoActivate {
        let launcher = Process()
        launcher.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        launcher.arguments = ["-a", "/Applications/Gemini.app"]
        try? launcher.run()
        launcher.waitUntilExit()
        while true {
            apps = NSRunningApplication.runningApplications(withBundleIdentifier:"com.google.GeminiMacOS")
            if apps.count == 1 && apps[0].isFinishedLaunching { break }
            try delay()
        }
    }
    guard apps.count == 1 else { try fail("app_not_running_or_ambiguous", "Exactly one Gemini instance is required") }
    let process = apps[0]
    guard process.bundleURL?.standardizedFileURL.path == "/Applications/Gemini.app" else { try fail("app_path_unverified", "Expected /Applications/Gemini.app") }
    let version = Bundle(path:"/Applications/Gemini.app")?.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String ?? "unknown"
    if ["new", "prepare", "send", "observe", "inspect-unsent", "inspect-approval", "approve", "cancel-approval", "stop"].contains(command) && version != "1.150.3.1601" { try fail("app_version_unverified", "Preparation supports version 1.150.3.1601 only") }
    let app = AXUIElementCreateApplication(process.processIdentifier)
    guard AXUIElementSetMessagingTimeout(app, 0.5) == .success else { try fail("ax_timeout_unavailable", "Could not set Accessibility timeout") }
    func mainWindow() throws -> AXUIElement {
        guard let main = element(try get(app, "AXMainWindow")), try str(main,"AXRole") == "AXWindow", try str(main,"AXSubrole") == "AXStandardWindow" else { try fail("window_unavailable", "Gemini standard main window unavailable") }
        guard let focused = element(try get(app,"AXFocusedWindow")) else { try fail("window_unavailable", "Gemini focused window unavailable") }
        guard CFEqual(focused,main) else { try fail("window_changed", "Focused window differs from main window") }
        guard try get(main,"AXMinimized") as? Bool == false, try get(main,"AXModal") as? Bool == false else { try fail("window_unavailable", "Main window is minimized, modal or cannot be verified") }
        return main
    }
    if autoActivate {
        if (try? mainWindow()) == nil {
            if process.isHidden { _ = process.unhide() }
            if let wins = (try? get(app, "AXWindows")) as? [AXUIElement] {
                for w in wins {
                    if (try? str(w, "AXSubrole")) == "AXStandardWindow" {
                        if (try? get(w, "AXMinimized")) as? Bool == true {
                            AXUIElementSetAttributeValue(w, "AXMinimized" as CFString, kCFBooleanFalse)
                        }
                        AXUIElementPerformAction(w, kAXRaiseAction as CFString)
                    } else if (try? get(w, "AXModal")) as? Bool == true || ((try? str(w, "AXTitle")) ?? "").contains("设置") || ((try? str(w, "AXTitle")) ?? "").contains("Settings") {
                        if let closeObj = try? get(w, "AXCloseButton"), let closeBtn = element(closeObj) {
                            AXUIElementPerformAction(closeBtn, kAXPressAction as CFString)
                        }
                    }
                }
            }
            if ((try? get(app, "AXWindows")) as? [AXUIElement])?.isEmpty ?? true {
                let launcher = Process()
                launcher.executableURL = URL(fileURLWithPath: "/usr/bin/open")
                launcher.arguments = ["-a", "/Applications/Gemini.app"]
                try? launcher.run()
                launcher.waitUntilExit()
            }
            _ = process.activate(options: [])
            let settleDeadline = min(deadline, ProcessInfo.processInfo.systemUptime + 4.0)
            while ProcessInfo.processInfo.systemUptime < settleDeadline {
                if (try? mainWindow()) != nil { break }
                _ = process.activate(options: [])
                if let fw = element(try? get(app, "AXFocusedWindow")),
                   ((try? str(fw, "AXSubrole")) != "AXStandardWindow" || (try? get(fw, "AXModal")) as? Bool == true),
                   let closeObj = try? get(fw, "AXCloseButton"), let closeBtn = element(closeObj) {
                    AXUIElementPerformAction(closeBtn, kAXPressAction as CFString)
                }
                Thread.sleep(forTimeInterval: 0.2)
            }
        }
    }
    let bound = try mainWindow()
    func nodes() throws -> [Node] {
        guard CFEqual(try mainWindow(),bound) else { try fail("window_changed", "Gemini main window changed") }
        return try tree(bound)
    }
    func composer(_ ns: [Node]) throws -> Node { try only(ns, "Expected one composer") { $0.role == "AXTextArea" } }
    func state() throws -> [String:Any] {
        let ns = try nodes(), c = try composer(ns), text = try value(c.e)
        let m = try only(ns,"Expected one model selector") { $0.id == "tab_stop_model_selector" }
        guard let model = selectorModel(m.label) else { try fail("model_unrecognized", "Model selector label is unsupported") }
        return ["mode": try mode(ns), "model": model, "prompt_sha256":digest(text), "prompt_length":text.utf8.count, "running": ns.contains { $0.id == "stop_button" }, "version":version, "pid":Int(process.processIdentifier), "window_binding":"main_focused_equal_global_uniqueness_unverified"]
    }
    // This traversal deliberately examines container roles instead of skipping history.
    func fullTree() throws -> [AXUIElement] {
        var all: [AXUIElement] = []
        func walk(_ e: AXUIElement, _ depth: Int) throws {
            try check(); guard depth <= 18, all.count < 1200 else { try fail("fresh_structure_unverified", "Accessibility tree exceeded limits") }
            let role = try str(e,"AXRole")
            guard !["AXRow","AXCell","AXList","AXOutline","AXTable","AXWebArea"].contains(role) else { try fail("fresh_structure_unverified", "History or an unsupported container is present") }
            all.append(e)
            let raw = try get(e,"AXChildren")
            if let raw = raw {
                guard let children = raw as? [AXUIElement] else { try fail("fresh_structure_unverified", "Child structure could not be read") }
                for child in children { try walk(child,depth+1) }
            } else if ["AXWindow","AXGroup","AXSplitGroup","AXScrollArea"].contains(role) {
                try fail("fresh_structure_unverified", "Container children are unavailable")
            }
        }
        try walk(observationMainContent(),0); return all
    }
    func verifyFreshTask(_ expectedPrompt: String) throws {
        _ = try nodes()
        guard try str(bound,"AXTitle") == "Gemini - 新对话" else { try fail("fresh_structure_unverified", "Expected a fresh conversation") }
        let all = try fullTree()
        let scrolls = try all.filter { try str($0,"AXRole") == "AXScrollArea" }
        guard scrolls.count == 2 else { try fail("fresh_structure_unverified", "Unexpected scroll structure") }
        let staticTexts = try all.filter { try str($0,"AXRole") == "AXStaticText" }
        guard staticTexts.count == 1 else { try fail("fresh_structure_unverified", "Expected one Task static text node") }
        let candidates = try scrolls.filter { e in
            let children = try get(e,"AXChildren") as? [AXUIElement] ?? []
            return children.contains { CFEqual($0,staticTexts[0]) }
        }
        guard candidates.count == 1, let children = try get(candidates[0],"AXChildren") as? [AXUIElement], children.count == (expectedPrompt.isEmpty ? 8 : 9) else { try fail("fresh_structure_unverified", "Unexpected Task content structure") }
        var buttonKinds = Set<String>(); var groupCount = 0; var greetingCount = 0; var composerCount = 0
        for child in children {
            let role = try str(child,"AXRole"), id = try str(child,"AXIdentifier")
            if role == "AXStaticText", CFEqual(child,staticTexts[0]) { greetingCount += 1; continue }
            if role == "AXScrollArea" {
                guard let nested = try get(child,"AXChildren") as? [AXUIElement], nested.count == 1, try str(nested[0],"AXRole") == "AXTextArea", try str(nested[0],"AXDescription") == "分配任务", Data((try value(nested[0])).utf8) == Data(expectedPrompt.utf8) else { try fail("fresh_structure_unverified", "Task composer differs from expected prompt") }
                composerCount += 1; continue
            }
            if role == "AXGroup", id == "chat-input-mode-toggle" {
                guard let pair = try get(child,"AXChildren") as? [AXUIElement], pair.count == 2 else { try fail("fresh_structure_unverified", "Task mode controls unavailable") }
                var identifiers = Set<String>(); var taskSelected = false; var askSelected = false
                for button in pair {
                    guard try str(button,"AXRole") == "AXButton" else { try fail("fresh_structure_unverified", "Unexpected mode control") }
                    let bid = try str(button,"AXIdentifier"); guard identifiers.insert(bid).inserted else { try fail("fresh_structure_unverified", "Duplicate mode control") }
                    if bid == "chat-input-mode-assign" { taskSelected = try get(button,"AXSelected") as? Bool == true }
                    if bid == "chat-input-mode-ask" { askSelected = try get(button,"AXSelected") as? Bool == true }
                }
                guard identifiers == Set(["chat-input-mode-ask","chat-input-mode-assign"]), taskSelected, !askSelected else { try fail("fresh_structure_unverified", "Task mode cannot be verified") }
                groupCount += 1; continue
            }
            if role == "AXButton" {
                let kind: String
                if id == "tab_stop_model_selector" { kind = "model" }
                else if id == "mic_button" { kind = "mic" }
                else if id == "send_button" { kind = "send" }
                else if id.isEmpty {
                    let description = try str(child,"AXDescription"), title = try str(child,"AXTitle")
                    if description == "附加" { kind = "attach" }
                    else if title == "文件夹" || description == "文件夹" { kind = "folder" }
                    else if description == "共享屏幕" { kind = "screen" }
                    else { try fail("fresh_structure_unverified", "Unknown Task content control") }
                } else { try fail("fresh_structure_unverified", "Unknown Task content control") }
                guard buttonKinds.insert(kind).inserted else { try fail("fresh_structure_unverified", "Duplicate Task content control") }
                continue
            }
            try fail("fresh_structure_unverified", "Unknown Task content node")
        }
        var expected = Set(["attach","folder","screen","model","mic"])
        if !expectedPrompt.isEmpty { expected.insert("send") }
        guard buttonKinds == expected, greetingCount == 1, composerCount == 1, groupCount == 1 else { try fail("fresh_structure_unverified", "Task content controls differ from the verified shape") }
    }
    func verifyFreshChat() throws {
        _ = try nodes()
        guard try str(bound,"AXTitle") == "Gemini - 新对话" else { try fail("fresh_structure_unverified", "Expected a fresh conversation") }
        let all = try fullTree()
        let scrolls = try all.filter { try str($0,"AXRole") == "AXScrollArea" }
        let texts = try all.filter { try str($0,"AXRole") == "AXStaticText" }
        guard scrolls.count == 2, texts.count == 1 else { try fail("fresh_structure_unverified", "Fresh Chat structure unavailable") }
        let roots = try scrolls.filter { e in (try get(e,"AXChildren") as? [AXUIElement] ?? []).contains { CFEqual($0,texts[0]) } }
        guard roots.count == 1, let children = try get(roots[0],"AXChildren") as? [AXUIElement], children.count == 8 else { try fail("fresh_structure_unverified", "Unexpected fresh Chat structure") }
        var kinds = Set<String>(), groups = 0, greetings = 0, composers = 0
        for child in children {
            let role = try str(child,"AXRole"), id = try str(child,"AXIdentifier")
            if role == "AXStaticText", CFEqual(child,texts[0]) { greetings += 1; continue }
            if role == "AXScrollArea" {
                guard let nested = try get(child,"AXChildren") as? [AXUIElement], nested.count == 1, try str(nested[0],"AXRole") == "AXTextArea", try str(nested[0],"AXDescription") == "问问 Gemini", try value(nested[0]).isEmpty else { try fail("fresh_structure_unverified", "Fresh Chat composer unavailable") }
                composers += 1; continue
            }
            if role == "AXGroup", id == "chat-input-mode-toggle" {
                guard let pair = try get(child,"AXChildren") as? [AXUIElement], pair.count == 2 else { try fail("fresh_structure_unverified", "Chat mode controls unavailable") }
                var identifiers = Set<String>(), askSelected = false, taskSelected = false
                for item in pair {
                    guard try str(item,"AXRole") == "AXButton" else { try fail("fresh_structure_unverified", "Unexpected mode control") }
                    let id = try str(item,"AXIdentifier"); guard identifiers.insert(id).inserted else { try fail("fresh_structure_unverified", "Duplicate mode control") }
                    if id == "chat-input-mode-ask" { askSelected = try get(item,"AXSelected") as? Bool == true }
                    if id == "chat-input-mode-assign" { taskSelected = try get(item,"AXSelected") as? Bool == true }
                }
                guard identifiers == Set(["chat-input-mode-ask","chat-input-mode-assign"]), askSelected, !taskSelected else { try fail("fresh_structure_unverified", "Chat mode unavailable") }
                groups += 1; continue
            }
            if role == "AXButton" {
                let kind: String
                if id == "tab_stop_model_selector" { kind = "model" }
                else if id == "mic_button" { kind = "mic" }
                else if id == "stc_button" { kind = "stc" }
                else if id.isEmpty {
                    let description = try str(child,"AXDescription")
                    if description == "附加" { kind = "attach" }
                    else if description == "共享屏幕" { kind = "screen" }
                    else { try fail("fresh_structure_unverified", "Unknown Chat content control") }
                } else { try fail("fresh_structure_unverified", "Unknown Chat content control") }
                guard kinds.insert(kind).inserted else { try fail("fresh_structure_unverified", "Duplicate Chat control") }; continue
            }
            try fail("fresh_structure_unverified", "Unknown Chat content node")
        }
        guard kinds == Set(["attach","screen","model","mic","stc"]), groups == 1, greetings == 1, composers == 1 else { try fail("fresh_structure_unverified", "Chat controls differ from observed shape") }
    }
        func children(_ e: AXUIElement) throws -> [AXUIElement] {
            guard let c = try get(e,"AXChildren") as? [AXUIElement] else { try fail("observation_unverified", "Required container children unavailable") }; return c
        }
        func mainContent() throws -> AXUIElement {
            let windowChildren = try children(bound)
            let groups = try windowChildren.filter { try str($0,"AXRole") == "AXGroup" }
            var splits: [AXUIElement] = []
            for group in groups { for child in try children(group) where try str(child,"AXRole") == "AXSplitGroup" { splits.append(child) } }
            guard splits.count == 1 else { try fail("observation_unverified", "Unique main content container unavailable") }
            let mains = try children(splits[0]).filter { try str($0,"AXRole") == "AXGroup" }
            guard mains.count == 1 else { try fail("observation_unverified", "Unique main content container unavailable") }
            return mains[0]
        }
        func observationMainContent() throws -> AXUIElement {
            let windowChildren = try children(bound)
            let groups = try windowChildren.filter { try str($0,"AXRole") == "AXGroup" }
            var splits:[AXUIElement] = []
            for group in groups { for child in try children(group) where try str(child,"AXRole") == "AXSplitGroup" { splits.append(child) } }
            guard splits.count == 1 else { try fail("observation_unverified", "Unique main split unavailable") }
            let mains = try children(splits[0]).filter { try str($0,"AXRole") == "AXGroup" }
            return try uniqueComposerGroup(mains,role:{ try str($0,"AXRole") },children:{ element in
                if let raw = try get(element,"AXChildren") {
                    guard let result = raw as? [AXUIElement] else { try fail("observation_unverified", "Main content children unavailable") }
                    return result
                }
                let role = try str(element,"AXRole")
                guard !["AXGroup","AXSplitGroup","AXScrollArea"].contains(role) else { try fail("observation_unverified", "Main content container incomplete") }
                return []
            })
        }
        func snapshot(requireComplete: Bool) throws -> AXUIElement {
            guard CFEqual(try mainWindow(),bound) else { try fail("window_changed", "Gemini main window changed") }
            let main = try ["observe", "inspect-approval", "approve", "cancel-approval", "stop"].contains(command) ? observationMainContent() : mainContent()
            var found: [AXUIElement] = []; var stopCount = 0; var visited = 0
            func walk(_ e: AXUIElement, _ depth: Int, _ underScroll: Bool, _ underRow: Bool, _ underCell: Bool) throws {
                try check(); visited += 1
                guard depth <= 18, visited <= 1200 else { try fail("observation_unverified", "History exceeds traversal limits") }
                let role = try str(e,"AXRole"), id = try str(e,"AXIdentifier")
                guard !role.isEmpty, !["AXWebArea","AXOutline"].contains(role) else { try fail("observation_unverified", "History has an unsupported container") }
                if id == "stop_button" { stopCount += 1 }
                if id == "userMessage.expandButton-userMessage.expandButton" {
                    guard role == "AXHeading", underScroll, underRow, underCell else { try fail("observation_unverified", "User message is outside expected history") }
                    found.append(e)
                }
                let raw = try get(e,"AXChildren")
                if let raw = raw {
                    guard let c = raw as? [AXUIElement] else { try fail("observation_unverified", "History children have unexpected type") }
                    for child in c { try walk(child,depth+1,underScroll || role == "AXScrollArea",underRow || role == "AXRow",underCell || role == "AXCell") }
                } else if ["AXGroup","AXScrollArea","AXRow","AXCell","AXList","AXTable"].contains(role) {
                    try fail("observation_unverified", "History container is incomplete")
                }
            }
            try walk(main,0,false,false,false)
            guard found.count == 1, !requireComplete || stopCount == 0 else { try fail("observation_unverified", "User message is ambiguous or task still running") }
            guard let actual = try get(found[0],"AXDescription") as? String, Data(actual.utf8) == Data(prompt.utf8), digest(actual) == receipt["prompt_sha256"] as? String else { try fail("observation_unverified", "Full user message does not match receipt") }
            if !requireComplete { return found[0] }
            let toolbars = try children(bound).filter { try str($0,"AXRole") == "AXToolbar" }
            guard toolbars.count == 1 else { try fail("observation_unverified", "Completion toolbar unavailable") }
            var completed = 0, toolbarStops = 0, toolbarVisits = 0
            func walkToolbar(_ e: AXUIElement, _ depth: Int) throws {
                try check(); toolbarVisits += 1
                guard depth <= 8, toolbarVisits <= 100 else { try fail("observation_unverified", "Toolbar exceeds traversal limits") }
                let role = try str(e,"AXRole"), id = try str(e,"AXIdentifier")
                if id == "stop_button" { toolbarStops += 1 }
                if role == "AXButton", try str(e,"AXDescription") == "已完成" { completed += 1 }
                if let raw = try get(e,"AXChildren") {
                    guard let c = raw as? [AXUIElement] else { try fail("observation_unverified", "Toolbar children unavailable") }
                    for child in c { try walkToolbar(child,depth+1) }
                } else if ["AXToolbar","AXGroup"].contains(role) { try fail("observation_unverified", "Toolbar container incomplete") }
            }
            try walkToolbar(toolbars[0],0)
            guard completed == 1, toolbarStops == 0 else { try fail("observation_unverified", "Explicit completion state unavailable") }
            return found[0]
        }
    if ["inspect-approval", "approve", "cancel-approval"].contains(command) {
        guard receipt["pid"] as? Int == Int(process.processIdentifier), receipt["version"] as? String == version else { try fail("receipt_mismatch", "Gemini process or version changed") }
        struct CardCandidate { let group:AXUIElement; let allow:AXUIElement; let cancel:AXUIElement; let details:AXUIElement; let label:String; let raw:String; let ancestors:[AXUIElement]; let previous:[AXUIElement]; let ancestorPrevious:[[AXUIElement]] }
        func captureCard() throws -> CardCandidate? {
            let first = try snapshot(requireComplete:false), second = try snapshot(requireComplete:false)
            guard CFEqual(first,second) else { try fail("observation_unverified", "Conversation changed while observing") }
        let main = try observationMainContent()
        var groups: [(element:AXUIElement, ancestors:[AXUIElement], previous:[AXUIElement], ancestorPrevious:[[AXUIElement]])] = [], allowCount = 0, visited = 0
        func collect(_ e:AXUIElement,_ depth:Int,_ ancestors:[AXUIElement],_ previous:[AXUIElement],_ ancestorPrevious:[[AXUIElement]]) throws {
            try check(); visited += 1
            guard depth <= 18, visited <= 1200 else { try fail("approval_card_unverified", "Confirmation structure exceeds limits") }
            let role = try str(e,"AXRole"), id = try str(e,"AXIdentifier")
            guard !role.isEmpty, !["AXWebArea","AXOutline"].contains(role) else { try fail("approval_card_unverified", "Unsupported confirmation structure") }
            if role == "AXGroup" { groups.append((e,ancestors,previous,ancestorPrevious)) }
            if role == "AXButton", id == "chat.failedTurnErrorView" { try fail("approval_card_stale", "Current turn has a failure state") }
            if role == "AXButton", id == "tab_stop_允许" { allowCount += 1 }
            let raw = try get(e,"AXChildren")
            if let raw = raw {
                guard let c = raw as? [AXUIElement] else { try fail("approval_card_unverified", "Confirmation children unavailable") }
                for (index,child) in c.enumerated() {
                    let previous = Array(c[max(0,index-3)..<index])
                    try collect(child,depth+1,ancestors+[e],previous,ancestorPrevious+[previous])
                }
            } else if ["AXGroup","AXScrollArea","AXRow","AXCell","AXList","AXTable"].contains(role) { try fail("approval_card_unverified", "Confirmation container incomplete") }
        }
        try collect(main,0,[],[],[])
        if allowCount == 0 { return nil }
        guard allowCount == 1 else { try fail("approval_card_unverified", "Confirmation controls are ambiguous") }
        var candidates: [(group:AXUIElement, children:[AXUIElement], label:String, ancestors:[AXUIElement], previous:[AXUIElement], ancestorPrevious:[[AXUIElement]])] = []
        for group in groups {
            let c = try children(group.element)
            let directAllow = try c.filter { try str($0,"AXRole") == "AXButton" && str($0,"AXIdentifier") == "tab_stop_允许" }
            if directAllow.count != 1 { continue }
            var labels:[String] = []
            for item in c where try str(item,"AXRole") == "AXHeading" {
                let description = try str(item,"AXDescription"), title = try str(item,"AXTitle")
                let label = description.isEmpty ? title : description
                let legacy = label == "要运行“Workspace Write”吗？"
                // Diagnostic output may expose only this tightly constrained fixed-shape tool heading.
                let randomized = label.range(of:"^要运行“[A-Za-z0-9_ .-]*[0-9a-fA-F]{32}[A-Za-z0-9_ .-]*”吗？$",options:.regularExpression) != nil
                if legacy || randomized { labels.append(label) }
            }
            if labels.count == 1 { candidates.append((group.element,c,labels[0],group.ancestors,group.previous,group.ancestorPrevious)) }
        }
        guard candidates.count == 1 else { try fail("approval_card_unverified", "A unique supported confirmation card is unavailable") }
        let card = candidates[0].children
        let allow = try card.filter { try str($0,"AXRole") == "AXButton" && str($0,"AXIdentifier") == "tab_stop_允许" && get($0,"AXEnabled") as? Bool == true }
        let cancel = try card.filter { try str($0,"AXRole") == "AXButton" && str($0,"AXIdentifier") == "tab_stop_取消" }
        let scroll = try card.filter { try str($0,"AXRole") == "AXScrollArea" }
        guard allow.count == 1, cancel.count == 1 else { try fail("approval_card_unverified", "Supported confirmation controls unavailable") }
        guard scroll.count == 1 else { try fail("approval_card_no_scroll", "Confirmation details scroll area unavailable") }
        let details = try children(scroll[0]).filter { try str($0,"AXRole") == "AXStaticText" }
        guard details.count == 1, let raw = try get(details[0],"AXValue") as? String, !raw.isEmpty, raw.utf8.count <= 8*1024*1024 else { try fail("approval_card_unverified", "Confirmation details unavailable") }
        return CardCandidate(group:candidates[0].group, allow:allow[0], cancel:cancel[0], details:details[0], label:candidates[0].label, raw:raw, ancestors:candidates[0].ancestors, previous:candidates[0].previous, ancestorPrevious:candidates[0].ancestorPrevious)
        }
        func verifyCardShape(_ candidate:CardCandidate, _ att:InstallationAttestation) throws {
            guard candidate.label == att.observedLabel, candidate.label.hasPrefix("要运行“"), candidate.label.hasSuffix("”吗？") else { try fail("approval_provenance_unverified", "Observed card label does not match attestation") }
            let card = try children(candidate.group)
            guard card.count == 6 else { try fail("approval_card_child_count", "Confirmation card shape unsupported") }
            let roles = try card.map { try str($0,"AXRole") }
            guard roles == ["AXHeading","AXStaticText","AXStaticText","AXScrollArea","AXButton","AXButton"], CFEqual(card[4],candidate.cancel), CFEqual(card[5],candidate.allow) else { try fail("approval_card_role_sequence", "Confirmation card shape unsupported") }
            let prefix = "要运行“", suffix = "”吗？"
            let toolLabel = String(candidate.label.dropFirst(prefix.count).dropLast(suffix.count))
            guard try get(card[1],"AXValue") as? String == "Allow Gemini to run \(toolLabel) on your machine?", try get(card[2],"AXValue") as? String == "Details" else { try fail("approval_card_label_text", "Confirmation card labels unsupported") }
            try verifyDetails(candidate.details,raw:candidate.raw)
        }
        let receiptID = receipt["receipt_id"] as! String, promptHash = digest(prompt)
        if command == "cancel-approval" {
            guard let first = try captureCard() else { return ["ok":true,"state":"no_pending","identity_verified":true,"receipt_id":receiptID,"prompt_sha256":promptHash] }
            guard try get(first.cancel,"AXEnabled") as? Bool == true else { try fail("control_disabled", "Cancel control disabled or unverifiable") }
            let cardHash = digest(first.raw)
            guard let second = try captureCard(), CFEqual(first.group,second.group), CFEqual(first.cancel,second.cancel), Data(first.raw.utf8) == Data(second.raw.utf8) else { try fail("cancel_card_changed", "Confirmation card changed") }
            try reserveCancel(receiptID,cardHash)
            guard let final = try captureCard(), CFEqual(first.group,final.group), CFEqual(first.cancel,final.cancel), Data(first.raw.utf8) == Data(final.raw.utf8), try get(final.cancel,"AXEnabled") as? Bool == true else { try fail("cancel_card_changed", "Confirmation card changed") }
            let target = Node(e:final.cancel,role:"AXButton",id:"tab_stop_取消",label:"",selected:nil,enabled:true)
            guard try !press(target) else { try fail("cancel_action_ambiguous", "Cancellation action result is unknown") }
            return ["ok":true,"state":"cancel_pressed","action_attempted":true,"receipt_id":receiptID,"prompt_sha256":promptHash,"card_sha256":cardHash]
        }
        if command == "approve" {
            guard let att = attestation, let attPath = opts["--attestation-file"] else { try fail("attestation_invalid", "Valid attestation required") }
            let leasePath = opts["--approval-file"]!
            let lease = try readApprovalLease(leasePath,receiptID:receiptID,promptHash:promptHash,attestationHash:att.hash)
            guard lease.expires <= att.expires else { try fail("approval_lease_invalid", "Authorization outlives attestation") }
            func checkCandidate(_ candidate:CardCandidate) throws {
                try verifyCardShape(candidate,att)
                let digest = try verifiedCardDigest(attestation:att,label:candidate.label,raw:candidate.raw)
                guard digest == lease.cardHash else { try fail("approval_card_changed", "Confirmation card changed") }
                let snapshot = try verifiedSnapshotData(receiptID:receiptID,promptHash:promptHash,attestation:att,label:candidate.label,raw:candidate.raw,cardHash:digest)
                guard SHA256.hash(data:snapshot).map({String(format:"%02x",$0)}).joined() == lease.snapshotHash else { try fail("approval_snapshot_unverified", "Private snapshot does not match authorization") }
            }
            func checkAttestation() throws {
                let latest = try readAttestation(attPath,expectedHash:att.hash,receiptPID:Int(process.processIdentifier))
                guard latest.bytes == att.bytes else { try fail("attestation_guard_changed", "Attestation changed") }
            }
            guard let first = try captureCard() else { try fail("approval_card_unverified", "A pending confirmation card is unavailable") }
            try checkCandidate(first); try checkAttestation()
            guard let second = try captureCard(), CFEqual(first.group,second.group), CFEqual(first.allow,second.allow) else { try fail("approval_card_changed", "Confirmation card changed") }
            try checkCandidate(second)
            let beforeMarker = try readApprovalLease(leasePath,receiptID:receiptID,promptHash:promptHash,attestationHash:att.hash)
            guard beforeMarker.bytes == lease.bytes else { try fail("approval_lease_invalid", "Authorization changed") }
            try reserveApproval(receiptID,lease.cardHash)
            try checkAttestation()
            guard let final = try captureCard(), CFEqual(first.group,final.group), CFEqual(first.allow,final.allow) else { try fail("approval_card_changed", "Confirmation card changed") }
            try checkCandidate(final)
            let finalLease = try readApprovalLease(leasePath,receiptID:receiptID,promptHash:promptHash,attestationHash:att.hash)
            guard finalLease.bytes == lease.bytes, finalLease.expires <= att.expires else { try fail("approval_lease_invalid", "Authorization changed") }
            let target = Node(e:final.allow,role:"AXButton",id:"tab_stop_允许",label:"",selected:nil,enabled:true)
            let ambiguous = try press(target)
            guard !ambiguous else { try fail("approval_action_ambiguous", "Approval action result is unknown") }
            return ["ok":true,"state":"approval_pressed","action_attempted":true,"receipt_id":receiptID,"prompt_sha256":promptHash,"card_sha256":lease.cardHash,"approval_id":lease.approvalID,"attestation_sha256":att.hash]
        }
        guard let candidate = try captureCard() else {
            if let att = attestation, let path = opts["--attestation-file"] { let latest = try readAttestation(path,expectedHash:att.hash,receiptPID:Int(process.processIdentifier)); guard latest.bytes == att.bytes else { try fail("attestation_guard_changed", "Attestation changed") } }
            var result:[String:Any] = ["ok":true,"state":"no_pending","identity_verified":true,"receipt_id":receiptID,"prompt_sha256":promptHash]
            if let att = attestation { result["attestation_sha256"] = att.hash }
            return result
        }
        let raw = candidate.raw
        if let att = attestation {
            guard let path = opts["--attestation-file"] else { try fail("approval_provenance_unverified", "Attestation unavailable") }
            try verifyCardShape(candidate,att)
            let cardHash = try verifiedCardDigest(attestation:att,label:candidate.label,raw:raw)
            guard let again = try captureCard(), CFEqual(candidate.group,again.group), CFEqual(candidate.allow,again.allow) else { try fail("approval_card_changed", "Confirmation card changed") }
            try verifyCardShape(again,att)
            guard try verifiedCardDigest(attestation:att,label:again.label,raw:again.raw) == cardHash else { try fail("approval_card_changed", "Confirmation card changed") }
            let finalAttestation = try readAttestation(path,expectedHash:att.hash,receiptPID:Int(process.processIdentifier))
            guard finalAttestation.bytes == att.bytes else { try fail("attestation_guard_changed", "Attestation changed") }
            let data = try verifiedSnapshotData(receiptID:receiptID,promptHash:promptHash,attestation:att,label:candidate.label,raw:raw,cardHash:cardHash)
            try writePrivateSnapshot(opts["--output"]!,data:data)
            return ["ok":true,"state":"pending","identity_verified":true,"receipt_id":receiptID,"prompt_sha256":promptHash,"card_sha256":cardHash,"snapshot_sha256":SHA256.hash(data:data).map {String(format:"%02x",$0)}.joined(),"attestation_sha256":att.hash]
        }
        func metadata(_ e:AXUIElement) throws -> [String:Any] {
            var result:[String:Any] = [:]
            for key in ["AXRole","AXIdentifier","AXTitle","AXDescription","AXHelp"] {
                if let text = try get(e,key) as? String { result[key] = text }
            }
            for key in ["AXAttributedDescription","AXAttributedValue"] {
                if let raw = try get(e,key) {
                    if let text = raw as? NSAttributedString { result[key] = text.string }
                    else if CFGetTypeID(raw) == CFAttributedStringGetTypeID() {
                        let attributed = unsafeBitCast(raw,to:CFAttributedString.self)
                        result[key] = CFAttributedStringGetString(attributed) as String
                    }
                }
            }
            var names: CFArray?
            if AXUIElementCopyAttributeNames(e,&names) == .success, let list = names as? [String] { result["AXAttributeNames"] = list }
            return result
        }
        var privateNodes = 0
        func metadataTree(_ e:AXUIElement,_ depth:Int) throws -> [String:Any] {
            try check(); privateNodes += 1
            guard depth <= 5, privateNodes <= 150 else { try fail("approval_card_unverified", "Diagnostic metadata exceeds limits") }
            var info = try metadata(e)
            if let raw = try get(e,"AXChildren") {
                guard let children = raw as? [AXUIElement] else { try fail("approval_card_unverified", "Diagnostic children unavailable") }
                info["children"] = try children.map { try metadataTree($0,depth+1) }
            }
            return info
        }
        func nearbyMetadata(_ e:AXUIElement,_ depth:Int) throws -> [String:Any] {
            try check(); var info = try metadata(e); privateNodes += 1
            if depth >= 3 || privateNodes >= 250 { info["diagnostic_truncated"] = true; return info }
            if let raw = try get(e,"AXChildren") {
                guard let children = raw as? [AXUIElement] else { info["diagnostic_incomplete"] = true; return info }
                info["children"] = try children.prefix(12).map { try nearbyMetadata($0,depth+1) }
                if children.count > 12 { info["diagnostic_truncated"] = true }
            }
            return info
        }
        let ancestorMetadata = try candidate.ancestors.map { try metadata($0) }
        let ancestorPreviousMetadata = try candidate.ancestorPrevious.dropLast().suffix(3).map { siblings in
            try siblings.suffix(1).map { try nearbyMetadata($0,0) }
        }
        let previousMetadata = try candidate.previous.map { try metadataTree($0,0) }
        let cardMetadata = try metadataTree(candidate.group,0)
        let directStatics = try children(candidate.group).filter { try str($0,"AXRole") == "AXStaticText" }
        let directStaticValues = try directStatics.map { try get($0,"AXValue") as? String ?? "" }
        let fingerprint = digest(raw)
        let record:[String:Any] = ["version":1,"state":"pending_unverified","identity_verified":true,"receipt_id":receiptID,"prompt_sha256":promptHash,"message_binding":"latest_unique_user_message","server_name":NSNull(),"tool_name":"workspace_write","card_sha256":fingerprint,"card_digest_scope":"raw_details_only_unverified","details_complete":false,"observed_label":candidate.label,"raw_details":raw,"diagnostic_ancestors":ancestorMetadata,"diagnostic_ancestor_previous_siblings":ancestorPreviousMetadata,"diagnostic_previous_siblings":previousMetadata,"diagnostic_card":cardMetadata,"diagnostic_direct_static_values":directStaticValues]
        let bytes = try json(record)
        try writePrivateSnapshot(opts["--output"]!,data:bytes)
        let snapshotHash = SHA256.hash(data:bytes).map { String(format:"%02x",$0) }.joined()
        return ["ok":true,"state":"pending_unverified","identity_verified":true,"receipt_id":receiptID,"prompt_sha256":promptHash,"card_sha256":fingerprint,"snapshot_sha256":snapshotHash,"server_observed":false,"details_complete":false,"observed_label":candidate.label]
    }
    if command == "inspect-unsent" {
        func unsentSnapshot() throws -> (AXUIElement,Data,String) {
            let ns = try nodes()
            guard !ns.contains(where: { $0.id == "stop_button" }) else { try fail("unsent_context_unverified", "Current task is running") }
            let c = try composer(ns), current = Data((try value(c.e)).utf8), expected = Data(prompt.utf8)
            _ = try classifyUnsentDraft(current,expected:expected)
            let currentMode = try mode(ns)
            let basis = try unsentBasisForMode(currentMode,current:current)
            if currentMode == "Chat" { try verifyFreshChat() }
            else { try verifyFreshTask(String(decoding:current,as:UTF8.self)) }
            return (c.e,current,basis)
        }
        let first = try unsentSnapshot(), second = try unsentSnapshot()
        guard CFEqual(first.0,second.0), first.1 == second.1, first.2 == second.2 else { try fail("unsent_context_unverified", "Current draft or mode changed during inspection") }
        let present = !first.1.isEmpty
        let basis = first.2
        return ["ok":true,"state":present ? "unsent_task_draft_present" : "unsent_context_empty", "task_id":opts["--task-id"]!, "prompt_sha256":digest(prompt), "prompt_length":prompt.utf8.count, "context_verified":true, "task_draft_present":present, "cleanup_verified":!present, "running":false, "pid":Int(process.processIdentifier), "version":version, "observation_basis":basis]
    }
    if command == "observe" {
        guard receipt["pid"] as? Int == Int(process.processIdentifier), receipt["version"] as? String == version else { try fail("receipt_mismatch", "Gemini process or version changed") }
        do {
            let first = try snapshot(requireComplete:true), second = try snapshot(requireComplete:true)
            guard CFEqual(first,second) else { try fail("observation_unverified", "Conversation changed while observing") }
            return ["ok":true, "state":"task_stopped_verified", "task_stopped_verified":true, "identity_verified":true, "identity_basis":"host_unique_capability_prompt", "receipt_id":receipt["receipt_id"]!, "prompt_sha256":digest(prompt), "message_binding":"latest_unique_user_message", "completion_observed":true, "pid":Int(process.processIdentifier), "global_task_state":"unverified"]
        } catch let e as Failure where e.code == "observation_unverified" {
            func failedSnapshot() throws -> (AXUIElement,AXUIElement,AXUIElement) {
                let message = try snapshot(requireComplete:false), main = try observationMainContent()
                var failed:[(AXUIElement,AXUIElement,String,Int)] = [], stopCount = 0, lastAllowIndex = 0, visited = 0
                func walk(_ e:AXUIElement,_ parent:AXUIElement?,_ depth:Int) throws {
                    try check(); visited += 1
                    guard depth <= 18, visited <= 1200 else { try fail("observation_unverified", "Failure state exceeds traversal limits") }
                    let role = try str(e,"AXRole"), id = try str(e,"AXIdentifier")
                    guard !role.isEmpty, !["AXWebArea","AXOutline"].contains(role) else { try fail("observation_unverified", "Failure state structure unsupported") }
                    if role == "AXButton", id == "stop_button" { stopCount += 1 }
                    if role == "AXButton", id == "tab_stop_允许" { lastAllowIndex = visited }
                    if role == "AXButton", id == "chat.failedTurnErrorView" {
                        guard let p = parent else { try fail("observation_unverified", "Failure control parent unavailable") }
                        let label = try str(e,"AXDescription")
                        guard label == "返回" || label == "重试" else { try fail("observation_unverified", "Failure control label unsupported") }
                        failed.append((e,p,label,visited))
                    }
                    if let raw = try get(e,"AXChildren") {
                        guard let c = raw as? [AXUIElement] else { try fail("observation_unverified", "Failure state children unavailable") }
                        for child in c { try walk(child,e,depth+1) }
                    } else if ["AXGroup","AXScrollArea","AXRow","AXCell","AXList","AXTable"].contains(role) { try fail("observation_unverified", "Failure state container incomplete") }
                }
                try walk(main,nil,0)
                let toolbars = try children(bound).filter { try str($0,"AXRole") == "AXToolbar" }
                guard toolbars.count == 1 else { try fail("observation_unverified", "Failure toolbar unavailable") }
                try walk(toolbars[0],nil,0)
                guard stopCount == 0, failed.count == 2, failed.filter({$0.2 == "返回"}).count == 1, failed.filter({$0.2 == "重试"}).count == 1, CFEqual(failed[0].1,failed[1].1), failed.allSatisfy({ lastAllowIndex == 0 || $0.3 > lastAllowIndex }) else { try fail("observation_unverified", "Native failed turn not uniquely established") }
                let back = failed.first { $0.2 == "返回" }!.0, retry = failed.first { $0.2 == "重试" }!.0
                return (message,back,retry)
            }
            let first = try failedSnapshot(), second = try failedSnapshot()
            guard CFEqual(first.0,second.0), CFEqual(first.1,second.1), CFEqual(first.2,second.2) else { try fail("observation_unverified", "Failure state changed while observing") }
            return ["ok":true, "state":"task_stopped_verified", "task_stopped_verified":true, "identity_verified":true, "identity_basis":"host_unique_capability_prompt", "receipt_id":receipt["receipt_id"]!, "prompt_sha256":digest(prompt), "message_binding":"latest_unique_user_message", "completion_observed":false, "failure_observed":true, "stop_basis":"native_failed_turn", "pid":Int(process.processIdentifier), "global_task_state":"unverified"]
        }
    }
    if command == "stop" {
        guard receipt["pid"] as? Int == Int(process.processIdentifier), receipt["version"] as? String == version else { try fail("receipt_mismatch", "Gemini process or version changed") }
        let first = try snapshot(requireComplete:false), second = try snapshot(requireComplete:false)
        guard CFEqual(first,second) else { try fail("observation_unverified", "Conversation changed before stop") }
        let ns = try nodes()
        let stops = ns.filter { $0.id == "stop_button" && $0.role == "AXButton" }
        guard stops.count <= 1 else { try fail("control_ambiguous", "Multiple stop controls appeared") }
        if stops.count == 1 {
            guard stops[0].enabled else { try fail("control_disabled", "Stop button is disabled") }
            _ = try press(stops[0])
            while true {
                let after = try nodes()
                if !after.contains(where: { $0.id == "stop_button" && $0.role == "AXButton" }) { break }
                try delay()
            }
        }
        let check1 = try snapshot(requireComplete:false), check2 = try snapshot(requireComplete:false)
        guard CFEqual(check1,check2) else { try fail("observation_unverified", "Conversation changed after stop") }
        let remainingStops = (try nodes()).filter { $0.id == "stop_button" && $0.role == "AXButton" }
        guard remainingStops.isEmpty else { try fail("stop_unverified", "Stop button still visible after stop attempt") }
        return ["ok":true, "state":"task_stopped_verified", "task_stopped_verified":true, "identity_verified":true, "identity_basis":"host_unique_capability_prompt", "receipt_id":receipt["receipt_id"]!, "prompt_sha256":digest(prompt), "message_binding":"latest_unique_user_message", "stop_pressed":stops.count == 1, "pid":Int(process.processIdentifier), "global_task_state":"unverified"]
    }
    if command == "status" {
        let ns = try nodes()
        let stops = ns.filter { $0.id == "stop_button" && $0.role == "AXButton" }
        guard stops.count <= 1 else { try fail("control_ambiguous", "Multiple stop controls appeared") }
        var output: [String:Any] = ["ok":true, "stop_visible":!stops.isEmpty, "pid":Int(process.processIdentifier), "version":version, "window_binding":"main_focused_equal_global_uniqueness_unverified"]
        if let m = try? mode(ns) { output["mode"] = m }
        if let selector = try? only(ns, "Model selector unavailable", { $0.id == "tab_stop_model_selector" }), let m = selectorModel(selector.label) { output["model"] = m }
        if let c = try? composer(ns), let text = try? value(c.e) { output["prompt_sha256"] = digest(text); output["prompt_length"] = text.utf8.count }
        return output
    }
    if command == "inspect" {
        let ns = try nodes(); let safeIDs: Set<String> = ["chat-input-mode-assign", "chat-input-mode-ask", "tab_stop_model_selector", "stop_button", "send_button"]
        let controls = ns.filter { safeIDs.contains($0.id) || $0.role == "AXTextArea" }.map { ["role":$0.role, "id":$0.id, "selected":$0.selected as Any? ?? NSNull(), "enabled":$0.enabled] as [String:Any] }
        return ["ok":true, "controls":controls, "pid":Int(process.processIdentifier), "version":version]
    }
    if command == "new" {
        operationStage = "new_validate_current_draft"
        let before = try nodes(), c = try composer(before)
        guard try value(c.e).isEmpty else { try fail("draft_present", "Existing draft preserved") }
        if !present.contains("--allow-background-running") {
            guard !before.contains(where:{ $0.id == "stop_button" }) else { try fail("task_running", "A task is already running") }
        }
        operationStage = "new_find_menu_action"
        guard let bar = element(try get(app,"AXMenuBar")), let menuItems = try get(bar,"AXChildren") as? [AXUIElement] else { try fail("new_action_unavailable", "Gemini menu bar unavailable") }
        let files = try menuItems.filter { try str($0,"AXRole") == "AXMenuBarItem" && str($0,"AXTitle") == "文件" }
        guard files.count == 1, let fileChildren = try get(files[0],"AXChildren") as? [AXUIElement] else { try fail("new_action_unavailable", "Unique File menu unavailable") }
        let menus = try fileChildren.filter { try str($0,"AXRole") == "AXMenu" }
        guard menus.count == 1, let entries = try get(menus[0],"AXChildren") as? [AXUIElement] else { try fail("new_action_unavailable", "File menu contents unavailable") }
        let matches = try entries.filter { try str($0,"AXRole") == "AXMenuItem" && str($0,"AXTitle") == "发起新对话" && str($0,"AXIdentifier") == "menuAction:" }
        guard matches.count == 1 else { try fail("new_action_unavailable", "Unique new-conversation menu item unavailable") }
        let enabled = try get(matches[0],"AXEnabled") as? Bool == true
        guard enabled else { try fail("control_disabled", "New-conversation menu item disabled or unverifiable") }
        _ = try nodes()
        let item = Node(e:matches[0], role:"AXMenuItem", id:"menuAction:", label:"", selected:nil, enabled:true)
        operationStage = "new_press_menu_action"
        navigationAttempted = true
        _ = try press(item)
        operationStage = "new_wait_empty_draft"
        while true {
            let ns = try nodes(), c = try composer(ns)
            if try str(bound,"AXTitle") == "Gemini - 新对话", try value(c.e).isEmpty, !ns.contains(where:{ $0.id == "stop_button" }) {
                let currentMode = try mode(ns)
                if currentMode == "Chat" {
                    operationStage = "new_verify_chat"
                    var lastChatFailure: Failure?
                    while true {
                        do { try verifyFreshChat(); break }
                        catch let e as Failure where e.code == "fresh_structure_unverified" || e.code == "control_missing" || e.code == "selection_unreadable" {
                            lastChatFailure = e
                            do { try delay() } catch { throw e }
                        }
                        catch let e as Failure where e.code == "timeout" { throw lastChatFailure ?? e }
                    }
                    let task = try only(try nodes(), "Task toggle unavailable") { $0.id == "chat-input-mode-assign" }
                    operationStage = "new_select_task"
                    _ = try press(task)
                }
                operationStage = "new_verify_task"
                var lastStructureFailure: Failure?
                while true {
                    do { try verifyFreshTask(""); break }
                    catch let e as Failure where e.code == "fresh_structure_unverified" || e.code == "control_missing" || e.code == "selection_unreadable" {
                        lastStructureFailure = e
                        do { try delay() } catch { throw e }
                    }
                    catch let e as Failure where e.code == "timeout" { throw lastStructureFailure ?? e }
                }
                return ["ok":true, "state":"new_draft_observed", "mode":"Task", "pid":Int(process.processIdentifier), "window_binding":"main_focused_equal_global_uniqueness_unverified", "global_task_state":"unverified"]
            }
            try delay()
        }
    }
    if command == "send" {
        guard receipt["pid"] as? Int == Int(process.processIdentifier), receipt["version"] as? String == version else { try fail("receipt_mismatch", "Gemini process or version changed") }
        try verifyFreshTask(prompt)
        let ns = try nodes(), c = try composer(ns), current = try value(c.e)
        let selector = try only(ns, "Expected one model selector") { $0.id == "tab_stop_model_selector" }
        guard try mode(ns) == "Task", selectorModel(selector.label) == wanted,
              Data(current.utf8) == Data(prompt.utf8), digest(current) == receipt["prompt_sha256"] as? String,
              current.utf8.count == receipt["prompt_length"] as? Int else { try fail("receipt_mismatch", "Current draft, mode or model differs from the prepared receipt") }
        guard !ns.contains(where:{ $0.id == "stop_button" }) else { try fail("task_running", "A task is already running") }
        let send = try only(ns, "Expected one send button") { $0.id == "send_button" && $0.role == "AXButton" }
        guard send.enabled else { try fail("control_disabled", "Send control is disabled") }
        _ = try nodes()
        try reserveSend(markerPath, receiptHash:receiptHash)
        try verifyFreshTask(prompt)
        let finalNodes = try nodes()
        let finalComposer = try composer(finalNodes)
        let finalSelector = try only(finalNodes, "Expected one model selector") { $0.id == "tab_stop_model_selector" }
        guard try mode(finalNodes) == "Task", selectorModel(finalSelector.label) == wanted,
              Data((try value(finalComposer.e)).utf8) == Data(prompt.utf8),
              !finalNodes.contains(where:{ $0.id == "stop_button" }) else { try fail("draft_changed", "Draft or task state changed before send") }
        let finalSend = try only(finalNodes, "Expected one send button") { $0.id == "send_button" && $0.role == "AXButton" }
        _ = try press(finalSend)
        while true {
            let after = try nodes()
            let stops = after.filter { $0.id == "stop_button" && $0.role == "AXButton" }
            if stops.count > 1 { try fail("control_ambiguous", "Multiple stop controls appeared") }
            let afterComposer = try composer(after)
            let afterText = try value(afterComposer.e)
            if stops.count == 1 && afterText.isEmpty {
                try markSubmissionObserved(markerPath,receiptHash:receiptHash)
                return ["ok":true, "state":"submission_observed", "submitted":true, "running":true, "receipt_id":receipt["receipt_id"]!, "pid":Int(process.processIdentifier), "version":version, "prompt_sha256":digest(prompt), "evidence":"stop_control_and_empty_composer"]
            }
            try delay()
        }
    }
    var ns = try nodes(); var c = try composer(ns); let original = try value(c.e)
    guard !ns.contains(where: { $0.id == "stop_button" }) else { try fail("task_running", "Wait for the current task") }
    guard original.isEmpty || digest(original) == opts["--replace-sha256"] else { try fail("draft_present", "Existing draft preserved; provide its exact SHA-256 to replace it") }
    // Require the observed fresh Task context before changing mode, model, or draft.
    try verifyFreshTask(original)
    let task = try only(ns,"Task toggle unavailable") { $0.id == "chat-input-mode-assign" }
    if try mode(ns) != "Task" {
        _ = try nodes()
        let ambiguous = try press(task)
        while true {
            do { ns = try nodes(); if try mode(ns) == "Task" { break }; try delay() }
            catch { if ambiguous { try fail("action_ambiguous", "Task press result could not be verified; do not retry blindly") }; throw error }
        }
    }
    var selector = try only(ns,"Model selector unavailable") { $0.id == "tab_stop_model_selector" }
    guard let current = selectorModel(selector.label) else { try fail("model_unrecognized", "Model selector label is unsupported") }
    if current != wanted {
        _ = try nodes()
        let ambiguous = try press(selector)
        let menuDeadline = min(deadline, ProcessInfo.processInfo.systemUptime + 3.0)
        var menuNodes: [Node] = []
        while true {
            do {
                ns = try nodes()
                menuNodes = ns.filter { $0.role == "AXButton" && modelMenuName($0.label) != nil }
                if menuNodes.contains(where: { modelMenuName($0.label) == wanted && $0.enabled }) { break }
                if ProcessInfo.processInfo.systemUptime >= menuDeadline { break }
                try delay()
            } catch { if ambiguous { try fail("action_ambiguous", "Model menu press result could not be verified; do not retry blindly") }; throw error }
        }
        var seenAvailable = Set<String>()
        var available: [String] = []
        for name in modelOrder {
            if menuNodes.contains(where: { modelMenuName($0.label) == name && $0.enabled }), seenAvailable.insert(name).inserted {
                available.append(name)
            }
        }
        observedAvailableModels = available
        let matches = menuNodes.filter { modelMenuName($0.label) == wanted }
        if matches.count > 1 { try fail("control_ambiguous", "Model menu has duplicate choices") }
        guard let target = matches.first, target.enabled else {
            _ = try? press(selector)
            try fail("model_unavailable", "Requested model \(wanted) is unavailable in Gemini app")
        }
        _ = try nodes()
        let selectionAmbiguous = try press(target)
        while true {
            do { ns = try nodes(); selector = try only(ns,"Model selector unavailable") { $0.id == "tab_stop_model_selector" }; if selectorModel(selector.label) == wanted { break }; try delay() }
            catch { if selectionAmbiguous { try fail("action_ambiguous", "Model selection result could not be verified; do not retry blindly") }; throw error }
        }
    }
    ns = try nodes(); c = try composer(ns)
    guard try value(c.e) == original else { try fail("draft_changed", "Composer changed during preparation") }
    try verifyFreshTask(original)
    _ = try nodes()
    try setText(c.e,prompt)
    try verifyFreshTask(prompt)
    var verified = try state()
    // Full UTF-8 byte comparison is required, not only a hash.
    ns = try nodes(); c = try composer(ns)
    guard Data((try value(c.e)).utf8) == Data(prompt.utf8), verified["prompt_sha256"] as? String == digest(prompt), verified["mode"] as? String == "Task", verified["model"] as? String == wanted else { try fail("verification_failed", "Prompt, mode or model could not be verified") }
    verified.merge(["ok":true, "state":"prepared", "receipt_id":UUID().uuidString, "submitted":false, "workspace":"unchanged_unverified", "access":"native_tools_not_enforced", "conversation_context":"fresh_task_no_chips_observed", "elapsed_ms":Int((ProcessInfo.processInfo.systemUptime-start)*1000)]) { _, new in new }
    try writeReceipt(verified)
    return verified
}
do {
    var result = try run(); if !isApprovalOperation && !isUnsentInspection { result["elapsed_ms"] = Int((ProcessInfo.processInfo.systemUptime-start)*1000) }; emit(result)
} catch {
    let f = error as? Failure ?? Failure(code:"io_error", detail:"Unexpected local I/O failure")
    let submissionUnknown = sendClaimed || f.code == "send_already_attempted"
    let approvalUnknown = approvalClaimed || f.code == "approval_already_attempted"
    let cancelUnknown = cancelClaimed || f.code == "cancel_already_attempted"
    var result: [String:Any] = ["ok":false, "state":cancelUnknown ? "cancel_unknown" : approvalUnknown ? "approval_unknown" : submissionUnknown ? "submission_unknown" : navigationAttempted ? "navigation_unknown" : "blocked", "error":["code":f.code,"detail":f.detail], "ui_mutation_possible":mutated, "submitted":submissionUnknown ? NSNull() : false as Any, "elapsed_ms":Int((ProcessInfo.processInfo.systemUptime-start)*1000)]
    if isApprovalOperation { result.removeValue(forKey:"submitted") }
    if let stage = operationStage { result["stage"] = stage }
    if let avail = observedAvailableModels { result["available_models"] = avail }
    if receiptFD >= 0 { if mutated { try? writeReceipt(result) } else { Darwin.close(receiptFD); receiptFD = -1; _ = unlink(receiptPath) } }
    emit(result); exit(2)
}
