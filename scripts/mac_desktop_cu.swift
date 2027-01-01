// mac_desktop_cu.swift
// App-agnostic macOS Real-User Desktop Computer Use CLI (Swift 5, zero third-party deps).
// Build: xcrun swiftc -parse-as-library -swift-version 5 -O mac_desktop_cu.swift -o mac_desktop_cu

import AppKit
import ApplicationServices
import AVFoundation
import CoreGraphics
import CoreMedia
import CoreText
import CoreVideo
import CryptoKit
import Darwin
import Foundation
import ImageIO
import ScreenCaptureKit
import Security
import UniformTypeIdentifiers

// MARK: - Exit Codes & Error Handling

enum ExitCode: Int32 {
    case ok = 0
    case runtimeError = 1
    case usageError = 2
    case permissionDenied = 3
    case safetyAssertionFailed = 4
    case watchdogTriggered = 42
}

struct CLIError: Error, LocalizedError {
    let code: ExitCode
    let message: String
    let details: [String: Any]?

    init(_ code: ExitCode, _ message: String, details: [String: Any]? = nil) {
        self.code = code
        self.message = message
        self.details = details
    }

    var errorDescription: String? { message }
}

// MARK: - JSON & Crypto Utilities

func sanitizeForJSON(_ value: Any) -> Any {
    if let d = value as? Double {
        return d.isFinite ? d : 0.0
    }
    if let f = value as? Float {
        return f.isFinite ? Double(f) : 0.0
    }
    if let cg = value as? CGFloat {
        return cg.isFinite ? Double(cg) : 0.0
    }
    if let dict = value as? [String: Any] {
        var out: [String: Any] = [:]
        out.reserveCapacity(dict.count)
        for (k, v) in dict {
            out[k] = sanitizeForJSON(v)
        }
        return out
    }
    if let arr = value as? [Any] {
        return arr.map { sanitizeForJSON($0) }
    }
    return value
}

func encodeJSON(_ obj: Any, pretty: Bool = true) throws -> Data {
    let clean = sanitizeForJSON(obj)
    var options: JSONSerialization.WritingOptions = [.sortedKeys, .withoutEscapingSlashes]
    if pretty {
        options.insert(.prettyPrinted)
    }
    return try JSONSerialization.data(withJSONObject: clean, options: options)
}

func emitJSON(_ obj: Any) throws {
    let data = try encodeJSON(obj, pretty: true)
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
}

func emitError(_ err: CLIError) {
    var payload: [String: Any] = [
        "error": err.message,
        "exit_code": Int(err.code.rawValue)
    ]
    if let details = err.details {
        payload["details"] = details
    }
    if let data = try? encodeJSON(payload, pretty: false) {
        FileHandle.standardError.write(data)
        FileHandle.standardError.write(Data("\n".utf8))
    } else {
        FileHandle.standardError.write(Data("Error: \(err.message)\n".utf8))
    }
}

func sha256Hex(data: Data) -> String {
    let digest = SHA256.hash(data: data)
    return digest.map { String(format: "%02x", $0) }.joined()
}

func sha256Hex(fileURL: URL) -> String? {
    guard let data = try? Data(contentsOf: fileURL, options: .mappedIfSafe) else { return nil }
    return sha256Hex(data: data)
}

func iso8601UTC(_ date: Date = Date()) -> String {
    let fmt = ISO8601DateFormatter()
    fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    fmt.timeZone = TimeZone(secondsFromGMT: 0)
    return fmt.string(from: date)
}

func parseISO8601(_ str: String) -> Date? {
    let f1 = ISO8601DateFormatter()
    f1.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let d = f1.date(from: str) { return d }

    let f2 = ISO8601DateFormatter()
    f2.formatOptions = [.withInternetDateTime]
    if let d = f2.date(from: str) { return d }

    let df = DateFormatter()
    df.locale = Locale(identifier: "en_US_POSIX")
    for pattern in [
        "yyyy-MM-dd HH:mm:ssZ",
        "yyyy-MM-dd HH:mm:ss",
        "yyyy-MM-dd'T'HH:mm:ss"
    ] {
        df.dateFormat = pattern
        if let d = df.date(from: str) { return d }
    }
    return nil
}

func rectDict(_ r: CGRect) -> [String: Any] {
    [
        "x": Double(r.origin.x),
        "y": Double(r.origin.y),
        "w": Double(r.size.width),
        "h": Double(r.size.height)
    ]
}

// MARK: - Argument Parser

struct ParsedArgs {
    let command: String
    let flags: Set<String>
    let values: [String: String]
    let positionals: [String]

    func string(_ key: String) -> String? { values[key] }
    func bool(_ key: String) -> Bool { flags.contains(key) }
    func int(_ key: String) throws -> Int? {
        guard let raw = values[key] else { return nil }
        guard let val = Int(raw) else {
            throw CLIError(.usageError, "Invalid integer for --\(key): \(raw)")
        }
        return val
    }
    func int32(_ key: String) throws -> Int32? {
        guard let raw = values[key] else { return nil }
        guard let val = Int32(raw) else {
            throw CLIError(.usageError, "Invalid 32-bit integer for --\(key): \(raw)")
        }
        return val
    }
    func uint32(_ key: String) throws -> UInt32? {
        guard let raw = values[key] else { return nil }
        guard let val = UInt32(raw) else {
            throw CLIError(.usageError, "Invalid unsigned integer for --\(key): \(raw)")
        }
        return val
    }
    func double(_ key: String) throws -> Double? {
        guard let raw = values[key] else { return nil }
        guard let val = Double(raw), val.isFinite else {
            throw CLIError(.usageError, "Invalid number for --\(key): \(raw)")
        }
        return val
    }
    func requireString(_ key: String) throws -> String {
        guard let val = values[key], !val.isEmpty else {
            throw CLIError(.usageError, "Missing required argument --\(key)")
        }
        return val
    }
    func requireDouble(_ key: String) throws -> Double {
        guard let val = try double(key) else {
            throw CLIError(.usageError, "Missing required numeric argument --\(key)")
        }
        return val
    }
}

let booleanFlags: Set<String> = [
    "on-screen-only",
    "double",
    "right",
    "list",
    "reveal-finder",
    "exit-on-warn",
    "help"
]

func parseArgs(_ rawArgs: [String]) throws -> ParsedArgs {
    guard rawArgs.count >= 2 else {
        throw CLIError(.usageError, "Missing subcommand. Run with --help for usage.")
    }
    let cmd = rawArgs[1]
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        return ParsedArgs(command: "help", flags: ["help"], values: [:], positionals: [])
    }

    var flags: Set<String> = []
    var values: [String: String] = [:]
    var positionals: [String] = []

    var i = 2
    while i < rawArgs.count {
        let token = rawArgs[i]
        if token == "--" {
            positionals.append(contentsOf: rawArgs[(i + 1)...])
            break
        }
        if token.hasPrefix("--") {
            let trimmed = String(token.dropFirst(2))
            if let eqIdx = trimmed.firstIndex(of: "=") {
                let k = String(trimmed[..<eqIdx])
                let v = String(trimmed[trimmed.index(after: eqIdx)...])
                values[k] = v
                i += 1
            } else if booleanFlags.contains(trimmed) {
                flags.insert(trimmed)
                i += 1
            } else {
                guard i + 1 < rawArgs.count else {
                    throw CLIError(.usageError, "Missing value for --\(trimmed)")
                }
                values[trimmed] = rawArgs[i + 1]
                i += 2
            }
        } else if token == "-h" {
            flags.insert("help")
            i += 1
        } else {
            positionals.append(token)
            i += 1
        }
    }
    return ParsedArgs(command: cmd, flags: flags, values: values, positionals: positionals)
}

// MARK: - System Inspection Helpers (Read-Only)

func readSwapUsage() -> [String: Any] {
    var swap = xsw_usage()
    var size = MemoryLayout<xsw_usage>.size
    let rc = sysctlbyname("vm.swapusage", &swap, &size, nil, 0)
    if rc != 0 {
        return [
            "available": false,
            "total_bytes": UInt64(0),
            "used_bytes": UInt64(0),
            "avail_bytes": UInt64(0),
            "encrypted": false
        ]
    }
    return [
        "available": true,
        "total_bytes": swap.xsu_total,
        "used_bytes": swap.xsu_used,
        "avail_bytes": swap.xsu_avail,
        "encrypted": swap.xsu_encrypted != 0
    ]
}

func readProcessPath(_ pid: pid_t) -> String {
    var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    let len = proc_pidpath(pid, &buffer, UInt32(buffer.count))
    if len > 0 {
        return String(cString: buffer)
    }
    return ""
}

func readProcessParentPid(_ pid: pid_t) -> pid_t? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
    guard ret == size else { return nil }
    return pid_t(info.pbi_ppid)
}

func readProcessRusage(_ pid: pid_t) -> rusage_info_v4? {
    var info = rusage_info_v4()
    let rc: Int32 = withUnsafeMutablePointer(to: &info) { ptr in
        ptr.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { rebound in
            proc_pid_rusage(pid, RUSAGE_INFO_V4, rebound)
        }
    }
    guard rc == 0 else { return nil }
    return info
}

func listAllPids() -> [pid_t] {
    let countBytes = proc_listallpids(nil, 0)
    guard countBytes > 0 else { return [] }
    let capacity = Int(countBytes) * 2
    var pids = [pid_t](repeating: 0, count: capacity)
    let actualCount = proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.size))
    guard actualCount > 0 else { return [] }
    return Array(pids.prefix(Int(actualCount))).filter { $0 > 0 }
}

func diskStats(path: String) -> [String: Any] {
    do {
        let attrs = try FileManager.default.attributesOfFileSystem(forPath: path)
        let freeBytes = (attrs[.systemFreeSize] as? NSNumber)?.uint64Value ?? 0
        let totalBytes = (attrs[.systemSize] as? NSNumber)?.uint64Value ?? 0
        return [
            "path": path,
            "free_bytes": freeBytes,
            "total_bytes": totalBytes,
            "free_gb": Double(freeBytes) / 1_073_741_824.0
        ]
    } catch {
        return [
            "path": path,
            "error": error.localizedDescription
        ]
    }
}

@MainActor
func displayInfoList() -> [[String: Any]] {
    _ = NSApplication.shared
    var result: [[String: Any]] = []
    let mainID = CGMainDisplayID()
    for screen in NSScreen.screens {
        guard let num = screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber else {
            continue
        }
        let displayID = CGDirectDisplayID(num.uint32Value)
        let cgBounds = CGDisplayBounds(displayID)
        let modeRate = CGDisplayCopyDisplayMode(displayID)?.refreshRate ?? 0.0
        let maxFPS = screen.maximumFramesPerSecond
        let effectiveRate = modeRate > 0 ? modeRate : Double(maxFPS)
        result.append([
            "display_id": UInt32(displayID),
            "localized_name": screen.localizedName,
            "is_main": displayID == mainID,
            "bounds": rectDict(cgBounds),
            "frame_appkit": rectDict(screen.frame),
            "backing_scale": Double(screen.backingScaleFactor),
            "refresh_rate_hz": effectiveRate,
            "mode_refresh_rate_hz": modeRate,
            "max_fps": maxFPS,
            "edr_max_potential": Double(screen.maximumPotentialExtendedDynamicRangeColorComponentValue),
            "edr_max_current": Double(screen.maximumExtendedDynamicRangeColorComponentValue),
            "edr_reference_max": Double(screen.maximumReferenceExtendedDynamicRangeColorComponentValue)
        ])
    }
    return result
}

@MainActor
func matchingDisplayInfo(for rect: CGRect, displays: [[String: Any]]) -> [String: Any]? {
    var best: [String: Any]?
    var bestArea: Double = -1.0
    for disp in displays {
        guard let b = disp["bounds"] as? [String: Any],
              let x = b["x"] as? Double,
              let y = b["y"] as? Double,
              let w = b["w"] as? Double,
              let h = b["h"] as? Double else { continue }
        let dRect = CGRect(x: x, y: y, width: w, height: h)
        let inter = rect.intersection(dRect)
        let area = inter.isNull ? 0.0 : Double(inter.width * inter.height)
        if area > bestArea {
            bestArea = area
            best = disp
        }
    }
    return best
}

func runSubprocess(executable: String, arguments: [String], timeoutSeconds: Double = 30.0) -> (exitCode: Int32, stdout: Data, stderr: Data, timedOut: Bool) {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: executable)
    proc.arguments = arguments

    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = errPipe

    var outData = Data()
    var errData = Data()
    let group = DispatchGroup()

    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
        outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        group.leave()
    }

    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
        errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        group.leave()
    }

    do {
        try proc.run()
    } catch {
        return (-1, Data(), Data(error.localizedDescription.utf8), false)
    }

    let deadline = Date().addingTimeInterval(timeoutSeconds)
    var timedOut = false
    while proc.isRunning {
        if Date() >= deadline {
            timedOut = true
            proc.terminate()
            usleep(100_000)
            if proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
            break
        }
        usleep(20_000)
    }
    proc.waitUntilExit()
    _ = group.wait(timeout: .now() + 5.0)
    return (proc.terminationStatus, outData, errData, timedOut)
}

func inspectAppBundle(appPath: String) -> [String: Any] {
    let url = URL(fileURLWithPath: appPath).standardizedFileURL
    let exists = FileManager.default.fileExists(atPath: url.path)
    guard exists else {
        return ["path": url.path, "exists": false]
    }
    var info: [String: Any] = [
        "path": url.path,
        "exists": true
    ]
    if let bundle = Bundle(url: url) {
        let dict = bundle.infoDictionary ?? [:]
        info["bundle_id"] = bundle.bundleIdentifier ?? ""
        info["bundle_name"] = (dict["CFBundleName"] as? String) ?? ""
        info["display_name"] = (dict["CFBundleDisplayName"] as? String) ?? ""
        info["short_version"] = (dict["CFBundleShortVersionString"] as? String) ?? ""
        info["bundle_version"] = (dict["CFBundleVersion"] as? String) ?? ""
        info["executable_path"] = bundle.executableURL?.path ?? ""
    }

    // Read-only Security framework signing metadata
    var staticCode: SecStaticCode?
    if SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess, let sc = staticCode {
        var cfInfo: CFDictionary?
        if SecCodeCopySigningInformation(sc, SecCSFlags(rawValue: kSecCSSigningInformation), &cfInfo) == errSecSuccess,
           let signDict = cfInfo as? [String: Any] {
            info["codesign_identifier"] = (signDict[kSecCodeInfoIdentifier as String] as? String) ?? ""
            info["codesign_team_id"] = (signDict[kSecCodeInfoTeamIdentifier as String] as? String) ?? ""
            if let flags = signDict[kSecCodeInfoFlags as String] as? NSNumber {
                info["codesign_flags"] = flags.uint32Value
            }
            if let format = signDict[kSecCodeInfoFormat as String] as? String {
                info["codesign_format"] = format
            }
        }
    }

    // Read-only deep codesign verification
    let cs = runSubprocess(
        executable: "/usr/bin/codesign",
        arguments: ["--verify", "--deep", "--strict", "--verbose=1", url.path],
        timeoutSeconds: 20.0
    )
    info["codesign_valid"] = (cs.exitCode == 0 && !cs.timedOut)
    info["codesign_exit_code"] = Int(cs.exitCode)
    let csMsg = String(data: cs.stderr, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    if !csMsg.isEmpty {
        info["codesign_message"] = csMsg
    }
    return info
}

// MARK: - Subcommand 1: preflight

@MainActor
func runPreflight(_ args: ParsedArgs) throws {
    _ = NSApplication.shared
    let axTrusted = AXIsProcessTrusted()
    let srGranted = CGPreflightScreenCaptureAccess()
    let osVer = ProcessInfo.processInfo.operatingSystemVersion
    let displays = displayInfoList()
    let swap = readSwapUsage()
    let cwd = FileManager.default.currentDirectoryPath

    #if arch(arm64)
    let arch = "arm64"
    #elseif arch(x86_64)
    let arch = "x86_64"
    #else
    let arch = "unknown"
    #endif

    var out: [String: Any] = [
        "command": "preflight",
        "timestamp_utc": iso8601UTC(),
        "accessibility_trusted": axTrusted,
        "screen_recording_granted": srGranted,
        "ready": axTrusted && srGranted,
        "architecture": arch,
        "macos_version_string": ProcessInfo.processInfo.operatingSystemVersionString,
        "macos_version": [
            "major": osVer.majorVersion,
            "minor": osVer.minorVersion,
            "patch": osVer.patchVersion
        ],
        "physical_memory_bytes": ProcessInfo.processInfo.physicalMemory,
        "physical_memory_gb": Double(ProcessInfo.processInfo.physicalMemory) / 1_073_741_824.0,
        "swap": swap,
        "displays": displays,
        "disk": [
            "root": diskStats(path: "/"),
            "cwd": diskStats(path: cwd)
        ]
    ]

    if let appPath = args.string("app") {
        out["app"] = inspectAppBundle(appPath: appPath)
    }
    if let bundleId = args.string("bundle-id") {
        let urls = NSWorkspace.shared.urlsForApplications(withBundleIdentifier: bundleId)
        out["registered_bundles"] = urls.map { $0.standardizedFileURL.path }
        if out["app"] == nil, let first = urls.first {
            out["app"] = inspectAppBundle(appPath: first.path)
        }
    }

    try emitJSON(out)
}

// MARK: - Subcommand 2: windows

@MainActor
func runWindows(_ args: ParsedArgs) throws {
    _ = NSApplication.shared
    let bundlePrefix = args.string("bundle-id")?.lowercased()
    let filterPid = try args.int32("pid")
    let onScreenOnly = args.bool("on-screen-only")

    var options: CGWindowListOption = [.excludeDesktopElements]
    if onScreenOnly {
        options.insert(.optionOnScreenOnly)
    } else {
        options.insert(.optionAll)
    }

    guard let rawList = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
        throw CLIError(.runtimeError, "CGWindowListCopyWindowInfo returned nil")
    }

    let displays = displayInfoList()
    var appCache: [pid_t: NSRunningApplication?] = [:]
    var pathCache: [pid_t: String] = [:]

    var windows: [[String: Any]] = []
    for entry in rawList {
        guard let wid = (entry[kCGWindowNumber as String] as? NSNumber)?.uint32Value,
              let pidNum = entry[kCGWindowOwnerPID as String] as? NSNumber else { continue }
        let pid = pid_t(pidNum.int32Value)
        if let fp = filterPid, pid != fp { continue }

        let runningApp: NSRunningApplication?
        if let cached = appCache[pid] {
            runningApp = cached
        } else {
            let resolved = NSRunningApplication(processIdentifier: pid)
            appCache[pid] = resolved
            runningApp = resolved
        }

        let bundleId = runningApp?.bundleIdentifier ?? ""
        if let prefix = bundlePrefix, !bundleId.lowercased().hasPrefix(prefix) {
            continue
        }

        let isOnscreen = (entry[kCGWindowIsOnscreen as String] as? NSNumber)?.boolValue ?? false
        if onScreenOnly && !isOnscreen { continue }

        let execPath: String
        if let cachedPath = pathCache[pid] {
            execPath = cachedPath
        } else {
            let p = readProcessPath(pid)
            let resolved = p.isEmpty ? (runningApp?.executableURL?.path ?? "") : p
            pathCache[pid] = resolved
            execPath = resolved
        }

        var bounds = CGRect.zero
        if let bDict = entry[kCGWindowBounds as String] as? NSDictionary {
            _ = CGRectMakeWithDictionaryRepresentation(bDict, &bounds)
        }

        let layer = (entry[kCGWindowLayer as String] as? NSNumber)?.intValue ?? 0
        let alpha = (entry[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1.0
        let ownerName = (entry[kCGWindowOwnerName as String] as? String) ?? ""
        let title = (entry[kCGWindowName as String] as? String) ?? ""

        var item: [String: Any] = [
            "window_id": wid,
            "pid": Int(pid),
            "bundle_id": bundleId,
            "bundle_url": runningApp?.bundleURL?.standardizedFileURL.path ?? "",
            "executable_path": execPath,
            "owner_name": ownerName,
            "title": title,
            "layer": layer,
            "alpha": alpha,
            "bounds": rectDict(bounds),
            "is_onscreen": isOnscreen,
            "is_active_app": runningApp?.isActive ?? false
        ]
        if let disp = matchingDisplayInfo(for: bounds, displays: displays) {
            item["display"] = disp
        }
        windows.append(item)
    }

    var frontmostInfo: [String: Any] = [:]
    if let fm = NSWorkspace.shared.frontmostApplication {
        let fpid = fm.processIdentifier
        let fpath = readProcessPath(fpid)
        frontmostInfo = [
            "pid": Int(fpid),
            "bundle_id": fm.bundleIdentifier ?? "",
            "bundle_url": fm.bundleURL?.standardizedFileURL.path ?? "",
            "executable_path": fpath.isEmpty ? (fm.executableURL?.path ?? "") : fpath,
            "localized_name": fm.localizedName ?? ""
        ]
    }

    try emitJSON([
        "command": "windows",
        "timestamp_utc": iso8601UTC(),
        "count": windows.count,
        "frontmost_app": frontmostInfo,
        "windows": windows
    ])
}

// MARK: - Accessibility Helpers

func axCopyAttr(_ element: AXUIElement, _ attr: String) -> CFTypeRef? {
    var value: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(element, attr as CFString, &value)
    guard err == .success else { return nil }
    return value
}

func axString(_ element: AXUIElement, _ attr: String) -> String {
    guard let val = axCopyAttr(element, attr) else { return "" }
    if let s = val as? String { return s }
    if let n = val as? NSNumber { return n.stringValue }
    if let a = val as? NSAttributedString { return a.string }
    return ""
}

func axTruncatedValue(_ element: AXUIElement, maxLen: Int = 200) -> String {
    guard let val = axCopyAttr(element, kAXValueAttribute) else { return "" }
    let s: String
    if let str = val as? String {
        s = str
    } else if let num = val as? NSNumber {
        s = num.stringValue
    } else if let attr = val as? NSAttributedString {
        s = attr.string
    } else {
        return ""
    }
    if s.count <= maxLen { return s }
    return String(s.prefix(maxLen)) + "…"
}

func axBool(_ element: AXUIElement, _ attr: String, defaultVal: Bool = false) -> Bool {
    guard let val = axCopyAttr(element, attr) else { return defaultVal }
    if let b = val as? Bool { return b }
    if let n = val as? NSNumber { return n.boolValue }
    return defaultVal
}

func axInt(_ element: AXUIElement, _ attr: String) -> Int? {
    guard let val = axCopyAttr(element, attr) else { return nil }
    if let n = val as? NSNumber { return n.intValue }
    return nil
}

func axPoint(_ element: AXUIElement, _ attr: String) -> CGPoint? {
    guard let val = axCopyAttr(element, attr), CFGetTypeID(val) == AXValueGetTypeID() else { return nil }
    let axVal = val as! AXValue
    var pt = CGPoint.zero
    guard AXValueGetValue(axVal, .cgPoint, &pt) else { return nil }
    return pt
}

func axSize(_ element: AXUIElement, _ attr: String) -> CGSize? {
    guard let val = axCopyAttr(element, attr), CFGetTypeID(val) == AXValueGetTypeID() else { return nil }
    let axVal = val as! AXValue
    var sz = CGSize.zero
    guard AXValueGetValue(axVal, .cgSize, &sz) else { return nil }
    return sz
}

func axFrame(_ element: AXUIElement) -> CGRect? {
    guard let pt = axPoint(element, kAXPositionAttribute),
          let sz = axSize(element, kAXSizeAttribute) else { return nil }
    return CGRect(origin: pt, size: sz)
}

func axChildren(_ element: AXUIElement) -> [AXUIElement] {
    if let arr = axCopyAttr(element, kAXChildrenAttribute) as? [AXUIElement] {
        return arr
    }
    return []
}

func axActions(_ element: AXUIElement) -> [String] {
    var cfActions: CFArray?
    guard AXUIElementCopyActionNames(element, &cfActions) == .success,
          let list = cfActions as? [String] else { return [] }
    return list
}

func findMatchingAXWindow(pid: pid_t, targetFrame: CGRect, targetTitle: String) -> AXUIElement? {
    let appEl = AXUIElementCreateApplication(pid)
    guard let windows = axCopyAttr(appEl, kAXWindowsAttribute) as? [AXUIElement], !windows.isEmpty else {
        return nil
    }
    var bestWindow: AXUIElement?
    var bestScore = Double.infinity

    for w in windows {
        let title = axString(w, kAXTitleAttribute)
        if let f = axFrame(w) {
            let delta = abs(f.origin.x - targetFrame.origin.x)
                + abs(f.origin.y - targetFrame.origin.y)
                + abs(f.size.width - targetFrame.size.width)
                + abs(f.size.height - targetFrame.size.height)
            let titlePenalty: Double = (!targetTitle.isEmpty && title == targetTitle) ? 0.0 : 5.0
            let score = Double(delta) + titlePenalty
            if score < bestScore {
                bestScore = score
                bestWindow = w
            }
        } else if !targetTitle.isEmpty && title == targetTitle {
            return w
        }
    }
    return bestWindow ?? windows.first
}

struct AXNodeInfo {
    let id: Int
    let parentId: Int?
    let depth: Int
    let role: String
    let subrole: String
    let identifier: String
    let title: String
    let description: String
    let label: String
    let value: String
    let enabled: Bool
    let focused: Bool
    let frame: CGRect?
    let actions: [String]

    func toDict() -> [String: Any] {
        var d: [String: Any] = [
            "id": id,
            "depth": depth,
            "role": role,
            "subrole": subrole,
            "identifier": identifier,
            "title": title,
            "description": description,
            "label": label,
            "value": value,
            "enabled": enabled,
            "focused": focused,
            "actions": actions
        ]
        if let p = parentId {
            d["parent_id"] = p
        }
        if let f = frame {
            d["frame"] = rectDict(f)
            d["center"] = [
                "x": Double(f.midX),
                "y": Double(f.midY)
            ]
        }
        return d
    }
}

func extractAXTree(root: AXUIElement, maxDepth: Int, maxNodes: Int) -> (nodes: [AXNodeInfo], truncated: Bool) {
    var nodes: [AXNodeInfo] = []
    var queue: [(element: AXUIElement, parentId: Int?, depth: Int)] = [(root, nil, 0)]
    var head = 0
    var truncated = false

    while head < queue.count {
        if nodes.count >= maxNodes {
            truncated = true
            break
        }
        let item = queue[head]
        head += 1

        let el = item.element
        let role = axString(el, kAXRoleAttribute)
        let subrole = axString(el, kAXSubroleAttribute)
        let identifier = axString(el, kAXIdentifierAttribute)
        let title = axString(el, kAXTitleAttribute)
        let desc = axString(el, kAXDescriptionAttribute)
        let help = axString(el, kAXHelpAttribute)
        let val = axTruncatedValue(el)
        let enabled = axBool(el, kAXEnabledAttribute, defaultVal: true)
        let focused = axBool(el, kAXFocusedAttribute, defaultVal: false)
        let frame = axFrame(el)
        let actions = axActions(el)

        let labelCandidates = [title, desc, help, identifier, val]
        let label = labelCandidates.first(where: { !$0.isEmpty }) ?? role

        let nodeId = nodes.count + 1
        nodes.append(AXNodeInfo(
            id: nodeId,
            parentId: item.parentId,
            depth: item.depth,
            role: role,
            subrole: subrole,
            identifier: identifier,
            title: title,
            description: desc,
            label: label,
            value: val,
            enabled: enabled,
            focused: focused,
            frame: frame,
            actions: actions
        ))

        if item.depth < maxDepth {
            let children = axChildren(el)
            for child in children {
                queue.append((child, nodeId, item.depth + 1))
            }
        }
    }

    return (nodes, truncated)
}

func writePNG(_ image: CGImage, to url: URL) throws {
    let dir = url.deletingLastPathComponent()
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    guard let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else {
        throw CLIError(.runtimeError, "Failed to create PNG image destination at \(url.path)")
    }
    CGImageDestinationAddImage(dest, image, nil)
    guard CGImageDestinationFinalize(dest) else {
        throw CLIError(.runtimeError, "Failed to finalize PNG at \(url.path)")
    }
}

let interactiveAXRoles: Set<String> = [
    "AXButton", "AXCheckBox", "AXRadioButton", "AXPopUpButton", "AXMenuButton",
    "AXSlider", "AXTextField", "AXTextArea", "AXSearchField", "AXComboBox",
    "AXSegmentedControl", "AXTab", "AXTabGroup", "AXDisclosureTriangle",
    "AXIncrementor", "AXLink", "AXMenuItem", "AXToolbar", "AXCell", "AXRow",
    "AXOutlineRow", "AXValueIndicator", "AXColorWell", "AXDateField", "AXImage"
]

func renderAnnotatedPNG(
    baseImage: CGImage,
    windowFrame: CGRect,
    nodes: [AXNodeInfo],
    outURL: URL
) throws -> Int {
    let width = baseImage.width
    let height = baseImage.height
    guard width > 0, height > 0, windowFrame.width > 0, windowFrame.height > 0 else {
        throw CLIError(.runtimeError, "Invalid image or window dimensions for annotation")
    }

    let colorSpace = baseImage.colorSpace ?? CGColorSpaceCreateDeviceRGB()
    let bitmapInfo = CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue)
    guard let ctx = CGContext(
        data: nil,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: width * 4,
        space: colorSpace,
        bitmapInfo: bitmapInfo.rawValue
    ) else {
        throw CLIError(.runtimeError, "Failed to create CGContext for annotated snapshot")
    }

    ctx.draw(baseImage, in: CGRect(x: 0, y: 0, width: width, height: height))

    let scaleX = CGFloat(width) / windowFrame.width
    let scaleY = CGFloat(height) / windowFrame.height
    let palette: [(CGFloat, CGFloat, CGFloat)] = [
        (0.95, 0.25, 0.25),
        (0.10, 0.72, 0.95),
        (0.20, 0.85, 0.40),
        (0.98, 0.65, 0.12),
        (0.80, 0.35, 0.98),
        (0.98, 0.30, 0.65)
    ]

    let fontSize = max(11.0, min(16.0, 11.0 * scaleX))
    let font = CTFontCreateWithName("Menlo-Bold" as CFString, fontSize, nil)
    let winArea = windowFrame.width * windowFrame.height
    var drawnCount = 0

    for node in nodes {
        guard let nf = node.frame, nf.width >= 4, nf.height >= 4 else { continue }
        let areaRatio = (nf.width * nf.height) / max(1.0, winArea)
        if node.depth == 0 || areaRatio > 0.92 { continue }

        let isInteresting = interactiveAXRoles.contains(node.role)
            || !node.actions.isEmpty
            || !node.title.isEmpty
            || !node.description.isEmpty
        if !isInteresting { continue }

        let clipped = nf.intersection(windowFrame)
        if clipped.isNull || clipped.width < 3 || clipped.height < 3 { continue }

        let px = (clipped.origin.x - windowFrame.origin.x) * scaleX
        let pw = clipped.size.width * scaleX
        let ph = clipped.size.height * scaleY
        let py = CGFloat(height) - ((clipped.origin.y - windowFrame.origin.y) * scaleY) - ph
        let boxRect = CGRect(x: px, y: py, width: pw, height: ph)

        let rgb = palette[drawnCount % palette.count]
        ctx.saveGState()
        ctx.setStrokeColor(red: rgb.0, green: rgb.1, blue: rgb.2, alpha: 0.92)
        ctx.setLineWidth(max(1.5, scaleX))
        ctx.stroke(boxRect)

        // Draw numbered pill tag at top-left corner of box
        let tagText = "\(node.id)"
        let attrs: [CFString: Any] = [
            kCTFontAttributeName: font,
            kCTForegroundColorAttributeName: CGColor(red: 1, green: 1, blue: 1, alpha: 1)
        ]
        let attrStr = CFAttributedStringCreate(nil, tagText as CFString, attrs as CFDictionary)!
        let line = CTLineCreateWithAttributedString(attrStr)
        let textBounds = CTLineGetBoundsWithOptions(line, .useGlyphPathBounds)
        let padX: CGFloat = 4.0 * max(1.0, scaleX * 0.6)
        let padY: CGFloat = 2.0 * max(1.0, scaleY * 0.6)
        let pillW = ceil(textBounds.width) + padX * 2
        let pillH = ceil(fontSize) + padY * 2
        let pillX = min(max(0, boxRect.minX), CGFloat(width) - pillW)
        let pillY = min(max(0, boxRect.maxY - pillH), CGFloat(height) - pillH)
        let pillRect = CGRect(x: pillX, y: pillY, width: pillW, height: pillH)

        ctx.setFillColor(red: rgb.0, green: rgb.1, blue: rgb.2, alpha: 0.92)
        ctx.fill(pillRect)

        ctx.textMatrix = .identity
        ctx.textPosition = CGPoint(x: pillX + padX - textBounds.origin.x, y: pillY + padY + 1)
        CTLineDraw(line, ctx)
        ctx.restoreGState()

        drawnCount += 1
    }

    guard let annotatedImage = ctx.makeImage() else {
        throw CLIError(.runtimeError, "Failed to produce annotated CGImage")
    }
    try writePNG(annotatedImage, to: outURL)
    return drawnCount
}

// MARK: - Subcommand 3: snapshot

@available(macOS 14.0, *)
@MainActor
func runSnapshot(_ args: ParsedArgs) async throws {
    _ = NSApplication.shared
    guard CGPreflightScreenCaptureAccess() else {
        throw CLIError(.permissionDenied, "Screen Recording permission is not granted. Enable it in System Settings > Privacy & Security > Screen & System Audio Recording.")
    }

    guard let windowId = try args.uint32("window-id") else {
        throw CLIError(.usageError, "Missing required --window-id WID")
    }
    let outPath = try args.requireString("out")
    let axOutPath = args.string("ax-out")
    let annotatedOutPath = args.string("annotated-out")
    let axDepth = try args.int("ax-depth") ?? 6
    let maxNodes = try args.int("max-nodes") ?? 400

    let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: false)
    guard let scWindow = content.windows.first(where: { $0.windowID == windowId }) else {
        throw CLIError(.runtimeError, "Window ID \(windowId) not found in SCShareableContent")
    }

    let filter = SCContentFilter(desktopIndependentWindow: scWindow)
    let config = SCStreamConfiguration()
    config.showsCursor = false
    config.ignoreShadowsSingleWindow = true
    config.capturesAudio = false
    config.scalesToFit = false
    let pixelW = max(1, Int((filter.contentRect.width * CGFloat(filter.pointPixelScale)).rounded()))
    let pixelH = max(1, Int((filter.contentRect.height * CGFloat(filter.pointPixelScale)).rounded()))
    config.width = pixelW
    config.height = pixelH

    let cgImage = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
    let outURL = URL(fileURLWithPath: outPath)
    try writePNG(cgImage, to: outURL)
    let pngSha = sha256Hex(fileURL: outURL) ?? ""

    let pid = scWindow.owningApplication?.processID ?? 0
    let axTrusted = AXIsProcessTrusted()
    var axNodes: [AXNodeInfo] = []
    var axTruncated = false
    var axAvailable = false
    var axError: String?

    if axTrusted && pid > 0 {
        if let axWin = findMatchingAXWindow(pid: pid, targetFrame: scWindow.frame, targetTitle: scWindow.title ?? "") {
            let extracted = extractAXTree(root: axWin, maxDepth: max(0, axDepth), maxNodes: max(1, maxNodes))
            axNodes = extracted.nodes
            axTruncated = extracted.truncated
            axAvailable = true
        } else {
            axError = "No matching AXWindow found for pid \(pid)"
        }
    } else if !axTrusted {
        axError = "Accessibility permission is not granted"
    }

    var axPayload: [String: Any] = [
        "window_id": windowId,
        "pid": Int(pid),
        "bundle_id": scWindow.owningApplication?.bundleIdentifier ?? "",
        "window_title": scWindow.title ?? "",
        "window_frame": rectDict(scWindow.frame),
        "ax_available": axAvailable,
        "node_count": axNodes.count,
        "truncated": axTruncated,
        "nodes": axNodes.map { $0.toDict() }
    ]
    if let err = axError {
        axPayload["ax_error"] = err
    }

    var axSha: String?
    if let axPath = axOutPath {
        let axURL = URL(fileURLWithPath: axPath)
        try FileManager.default.createDirectory(at: axURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let axData = try encodeJSON(axPayload, pretty: true)
        try axData.write(to: axURL, options: .atomic)
        axSha = sha256Hex(data: axData)
    }

    var annotatedSha: String?
    var annotatedCount = 0
    if let annPath = annotatedOutPath {
        let annURL = URL(fileURLWithPath: annPath)
        annotatedCount = try renderAnnotatedPNG(
            baseImage: cgImage,
            windowFrame: scWindow.frame,
            nodes: axNodes,
            outURL: annURL
        )
        annotatedSha = sha256Hex(fileURL: annURL)
    }

    var result: [String: Any] = [
        "command": "snapshot",
        "timestamp_utc": iso8601UTC(),
        "window_id": windowId,
        "pid": Int(pid),
        "bundle_id": scWindow.owningApplication?.bundleIdentifier ?? "",
        "executable_path": pid > 0 ? readProcessPath(pid) : "",
        "window_frame": rectDict(scWindow.frame),
        "image_width": cgImage.width,
        "image_height": cgImage.height,
        "point_pixel_scale": Double(filter.pointPixelScale),
        "out": outURL.path,
        "sha256": pngSha,
        "ax_available": axAvailable,
        "ax_node_count": axNodes.count,
        "ax_truncated": axTruncated
    ]
    if let err = axError { result["ax_error"] = err }
    if let p = axOutPath {
        result["ax_out"] = URL(fileURLWithPath: p).path
        result["ax_sha256"] = axSha ?? ""
    }
    if let p = annotatedOutPath {
        result["annotated_out"] = URL(fileURLWithPath: p).path
        result["annotated_sha256"] = annotatedSha ?? ""
        result["annotated_box_count"] = annotatedCount
    }
    try emitJSON(result)
}

// MARK: - HID Input Helpers & Subcommands 4 & 5

func requireAccessibility() throws {
    guard AXIsProcessTrusted() else {
        throw CLIError(.permissionDenied, "Accessibility permission is not granted. Enable it in System Settings > Privacy & Security > Accessibility.")
    }
}

@MainActor
func verifyExpectedPid(_ expectedPid: Int32?) throws -> [String: Any] {
    _ = NSApplication.shared
    let fm = NSWorkspace.shared.frontmostApplication
    let actualPid = fm?.processIdentifier ?? 0
    let info: [String: Any] = [
        "pid": Int(actualPid),
        "bundle_id": fm?.bundleIdentifier ?? "",
        "localized_name": fm?.localizedName ?? ""
    ]
    if let exp = expectedPid, actualPid != exp {
        throw CLIError(
            .safetyAssertionFailed,
            "Frontmost PID mismatch: expected \(exp), actual \(actualPid) (\(fm?.bundleIdentifier ?? "unknown"))",
            details: [
                "expected_pid": Int(exp),
                "actual_frontmost": info
            ]
        )
    }
    return info
}

func parseModifiers(_ raw: String?) throws -> (flags: CGEventFlags, names: [String]) {
    guard let raw = raw, !raw.isEmpty else { return ([], []) }
    var flags: CGEventFlags = []
    var names: [String] = []
    for part in raw.split(separator: ",") {
        let token = part.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch token {
        case "cmd", "command", "meta", "super":
            flags.insert(.maskCommand)
            names.append("cmd")
        case "shift":
            flags.insert(.maskShift)
            names.append("shift")
        case "opt", "option", "alt":
            flags.insert(.maskAlternate)
            names.append("opt")
        case "ctrl", "control":
            flags.insert(.maskControl)
            names.append("ctrl")
        case "fn", "secondaryfn":
            flags.insert(.maskSecondaryFn)
            names.append("fn")
        case "":
            continue
        default:
            throw CLIError(.usageError, "Unknown modifier: \(token)")
        }
    }
    return (flags, names)
}

func parsePointPair(_ raw: String, flagName: String) throws -> CGPoint {
    let parts = raw.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
    guard parts.count == 2,
          let x = Double(parts[0]), x.isFinite,
          let y = Double(parts[1]), y.isFinite else {
        throw CLIError(.usageError, "Invalid coordinate pair for --\(flagName): expected X,Y, got \(raw)")
    }
    return CGPoint(x: x, y: y)
}

func postMouseEvent(
    source: CGEventSource,
    type: CGEventType,
    point: CGPoint,
    button: CGMouseButton,
    flags: CGEventFlags = [],
    clickState: Int64 = 1
) throws {
    guard let ev = CGEvent(mouseEventSource: source, mouseType: type, mouseCursorPosition: point, mouseButton: button) else {
        throw CLIError(.runtimeError, "Failed to create CGEvent for mouse action")
    }
    ev.flags = flags
    if type == .leftMouseDown || type == .leftMouseUp || type == .rightMouseDown || type == .rightMouseUp {
        ev.setIntegerValueField(.mouseEventClickState, value: clickState)
    }
    ev.post(tap: .cghidEventTap)
}

@MainActor
func runClick(_ args: ParsedArgs) throws {
    try requireAccessibility()
    let expectPid = try args.int32("expect-pid")
    _ = try verifyExpectedPid(expectPid)

    let x = try args.requireDouble("x")
    let y = try args.requireDouble("y")
    let isDouble = args.bool("double")
    let isRight = args.bool("right")
    if isDouble && isRight {
        throw CLIError(.usageError, "Cannot specify both --double and --right")
    }
    let (flags, modNames) = try parseModifiers(args.string("modifiers"))
    let pt = CGPoint(x: x, y: y)

    guard let source = CGEventSource(stateID: .hidSystemState) else {
        throw CLIError(.runtimeError, "Failed to create CGEventSource")
    }

    try postMouseEvent(source: source, type: .mouseMoved, point: pt, button: .left, flags: flags)
    usleep(12_000)

    if isRight {
        try postMouseEvent(source: source, type: .rightMouseDown, point: pt, button: .right, flags: flags, clickState: 1)
        usleep(25_000)
        try postMouseEvent(source: source, type: .rightMouseUp, point: pt, button: .right, flags: flags, clickState: 1)
    } else if isDouble {
        try postMouseEvent(source: source, type: .leftMouseDown, point: pt, button: .left, flags: flags, clickState: 1)
        usleep(20_000)
        try postMouseEvent(source: source, type: .leftMouseUp, point: pt, button: .left, flags: flags, clickState: 1)
        usleep(35_000)
        try postMouseEvent(source: source, type: .leftMouseDown, point: pt, button: .left, flags: flags, clickState: 2)
        usleep(20_000)
        try postMouseEvent(source: source, type: .leftMouseUp, point: pt, button: .left, flags: flags, clickState: 2)
    } else {
        try postMouseEvent(source: source, type: .leftMouseDown, point: pt, button: .left, flags: flags, clickState: 1)
        usleep(25_000)
        try postMouseEvent(source: source, type: .leftMouseUp, point: pt, button: .left, flags: flags, clickState: 1)
    }

    let fmAfter = try verifyExpectedPid(nil)
    try emitJSON([
        "command": "click",
        "timestamp_utc": iso8601UTC(),
        "x": x,
        "y": y,
        "button": isRight ? "right" : "left",
        "clicks": isDouble ? 2 : 1,
        "modifiers": modNames,
        "frontmost_after": fmAfter
    ])
}

@MainActor
func runMove(_ args: ParsedArgs) throws {
    try requireAccessibility()
    let expectPid = try args.int32("expect-pid")
    _ = try verifyExpectedPid(expectPid)

    let x = try args.requireDouble("x")
    let y = try args.requireDouble("y")
    let pt = CGPoint(x: x, y: y)

    guard let source = CGEventSource(stateID: .hidSystemState) else {
        throw CLIError(.runtimeError, "Failed to create CGEventSource")
    }
    try postMouseEvent(source: source, type: .mouseMoved, point: pt, button: .left)

    try emitJSON([
        "command": "move",
        "timestamp_utc": iso8601UTC(),
        "x": x,
        "y": y
    ])
}

@MainActor
func runDrag(_ args: ParsedArgs) throws {
    try requireAccessibility()
    let expectPid = try args.int32("expect-pid")
    _ = try verifyExpectedPid(expectPid)

    let fromPt = try parsePointPair(try args.requireString("from"), flagName: "from")
    let toPt = try parsePointPair(try args.requireString("to"), flagName: "to")
    let durationMs = max(20, try args.int("duration-ms") ?? 300)
    let steps = max(2, min(500, try args.int("steps") ?? 20))
    let (flags, modNames) = try parseModifiers(args.string("modifiers"))

    guard let source = CGEventSource(stateID: .hidSystemState) else {
        throw CLIError(.runtimeError, "Failed to create CGEventSource")
    }

    try postMouseEvent(source: source, type: .mouseMoved, point: fromPt, button: .left, flags: flags)
    usleep(15_000)
    try postMouseEvent(source: source, type: .leftMouseDown, point: fromPt, button: .left, flags: flags, clickState: 1)
    usleep(30_000)

    let stepSleepUs = useconds_t(max(1_000, (durationMs * 1_000) / steps))
    for i in 1...steps {
        let t = CGFloat(i) / CGFloat(steps)
        let cur = CGPoint(
            x: fromPt.x + (toPt.x - fromPt.x) * t,
            y: fromPt.y + (toPt.y - fromPt.y) * t
        )
        try postMouseEvent(source: source, type: .leftMouseDragged, point: cur, button: .left, flags: flags)
        usleep(stepSleepUs)
    }
    usleep(20_000)
    try postMouseEvent(source: source, type: .leftMouseUp, point: toPt, button: .left, flags: flags, clickState: 1)

    let fmAfter = try verifyExpectedPid(nil)
    try emitJSON([
        "command": "drag",
        "timestamp_utc": iso8601UTC(),
        "from": ["x": Double(fromPt.x), "y": Double(fromPt.y)],
        "to": ["x": Double(toPt.x), "y": Double(toPt.y)],
        "duration_ms": durationMs,
        "steps": steps,
        "modifiers": modNames,
        "frontmost_after": fmAfter
    ])
}

@MainActor
func runScroll(_ args: ParsedArgs) throws {
    try requireAccessibility()
    let expectPid = try args.int32("expect-pid")
    _ = try verifyExpectedPid(expectPid)

    let x = try args.requireDouble("x")
    let y = try args.requireDouble("y")
    guard let dy = try args.int32("dy") else {
        throw CLIError(.usageError, "Missing required integer --dy N")
    }
    let dx = try args.int32("dx") ?? 0
    let unitRaw = (args.string("unit") ?? "pixel").lowercased()
    let unit: CGScrollEventUnit = (unitRaw == "line") ? .line : .pixel
    let pt = CGPoint(x: x, y: y)

    guard let source = CGEventSource(stateID: .hidSystemState) else {
        throw CLIError(.runtimeError, "Failed to create CGEventSource")
    }
    try postMouseEvent(source: source, type: .mouseMoved, point: pt, button: .left)
    usleep(10_000)

    guard let scrollEvent = CGEvent(
        scrollWheelEvent2Source: source,
        units: unit,
        wheelCount: 2,
        wheel1: dy,
        wheel2: dx,
        wheel3: 0
    ) else {
        throw CLIError(.runtimeError, "Failed to create scroll CGEvent")
    }
    scrollEvent.post(tap: .cghidEventTap)

    try emitJSON([
        "command": "scroll",
        "timestamp_utc": iso8601UTC(),
        "x": x,
        "y": y,
        "dx": Int(dx),
        "dy": Int(dy),
        "unit": unit == .line ? "line" : "pixel"
    ])
}

let macKeyCodeTable: [String: CGKeyCode] = [
    // Letters
    "a": 0x00, "s": 0x01, "d": 0x02, "f": 0x03, "h": 0x04, "g": 0x05, "z": 0x06, "x": 0x07,
    "c": 0x08, "v": 0x09, "b": 0x0B, "q": 0x0C, "w": 0x0D, "e": 0x0E, "r": 0x0F, "y": 0x10,
    "t": 0x11, "o": 0x1F, "u": 0x20, "i": 0x22, "p": 0x23, "l": 0x25, "j": 0x26, "k": 0x28,
    "n": 0x2D, "m": 0x2E,
    // Digits
    "1": 0x12, "2": 0x13, "3": 0x14, "4": 0x15, "6": 0x16, "5": 0x17, "9": 0x19, "7": 0x1A,
    "8": 0x1C, "0": 0x1D,
    // Punctuation
    "=": 0x18, "equal": 0x18, "equals": 0x18, "plus": 0x18,
    "-": 0x1B, "minus": 0x1B, "hyphen": 0x1B,
    "]": 0x1E, "rightbracket": 0x1E,
    "[": 0x21, "leftbracket": 0x21,
    "'": 0x27, "quote": 0x27, "apostrophe": 0x27,
    ";": 0x29, "semicolon": 0x29,
    "\\": 0x2A, "backslash": 0x2A,
    ",": 0x2B, "comma": 0x2B,
    "/": 0x2C, "slash": 0x2C,
    ".": 0x2F, "period": 0x2F, "dot": 0x2F,
    "`": 0x32, "grave": 0x32, "backtick": 0x32,
    // Control & navigation
    "return": 0x24, "enter": 0x24,
    "tab": 0x30,
    "space": 0x31, "spacebar": 0x31,
    "delete": 0x33, "backspace": 0x33,
    "escape": 0x35, "esc": 0x35,
    "forwarddelete": 0x75, "fwddelete": 0x75, "del": 0x75,
    "home": 0x73,
    "end": 0x77,
    "pageup": 0x74, "pgup": 0x74,
    "pagedown": 0x79, "pgdn": 0x79,
    "left": 0x7B, "leftarrow": 0x7B,
    "right": 0x7C, "rightarrow": 0x7C,
    "down": 0x7D, "downarrow": 0x7D,
    "up": 0x7E, "uparrow": 0x7E,
    // Function keys
    "f1": 0x7A, "f2": 0x78, "f3": 0x63, "f4": 0x76, "f5": 0x60, "f6": 0x61,
    "f7": 0x62, "f8": 0x64, "f9": 0x65, "f10": 0x6D, "f11": 0x67, "f12": 0x6F
]

func resolveKeyCode(_ rawName: String) throws -> CGKeyCode {
    let lower = rawName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if let code = macKeyCodeTable[lower] {
        return code
    }
    if lower.hasPrefix("keycode:") {
        let numStr = String(lower.dropFirst("keycode:".count))
        if numStr.hasPrefix("0x"), let v = UInt16(numStr.dropFirst(2), radix: 16) {
            return CGKeyCode(v)
        }
        if let v = UInt16(numStr) {
            return CGKeyCode(v)
        }
    }
    throw CLIError(.usageError, "Unknown key name: \(rawName)")
}

@MainActor
func runKey(_ args: ParsedArgs) throws {
    try requireAccessibility()
    let expectPid = try args.int32("expect-pid")
    _ = try verifyExpectedPid(expectPid)

    let keyName = try args.requireString("key")
    let keyCode = try resolveKeyCode(keyName)
    let (flags, modNames) = try parseModifiers(args.string("modifiers"))

    guard let source = CGEventSource(stateID: .hidSystemState),
          let down = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: true),
          let up = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: false) else {
        throw CLIError(.runtimeError, "Failed to create keyboard CGEvent")
    }
    down.flags = flags
    up.flags = flags
    down.post(tap: .cghidEventTap)
    usleep(20_000)
    up.post(tap: .cghidEventTap)

    let fmAfter = try verifyExpectedPid(nil)
    try emitJSON([
        "command": "key",
        "timestamp_utc": iso8601UTC(),
        "key": keyName,
        "keycode": Int(keyCode),
        "modifiers": modNames,
        "frontmost_after": fmAfter
    ])
}

@MainActor
func runType(_ args: ParsedArgs) throws {
    try requireAccessibility()
    let expectPid = try args.int32("expect-pid")
    _ = try verifyExpectedPid(expectPid)

    let text = try args.requireString("text")
    let delayMs = max(0, try args.int("delay-ms") ?? 12)

    guard let source = CGEventSource(stateID: .hidSystemState) else {
        throw CLIError(.runtimeError, "Failed to create CGEventSource")
    }

    var charsSent = 0
    for ch in text {
        if ch == "\n" {
            if let down = CGEvent(keyboardEventSource: source, virtualKey: 0x24, keyDown: true),
               let up = CGEvent(keyboardEventSource: source, virtualKey: 0x24, keyDown: false) {
                down.post(tap: .cghidEventTap)
                usleep(8_000)
                up.post(tap: .cghidEventTap)
            }
        } else if ch == "\t" {
            if let down = CGEvent(keyboardEventSource: source, virtualKey: 0x30, keyDown: true),
               let up = CGEvent(keyboardEventSource: source, virtualKey: 0x30, keyDown: false) {
                down.post(tap: .cghidEventTap)
                usleep(8_000)
                up.post(tap: .cghidEventTap)
            }
        } else {
            var utf16 = Array(String(ch).utf16)
            if let down = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: true),
               let up = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: false) {
                down.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: &utf16)
                up.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: &utf16)
                down.post(tap: .cghidEventTap)
                usleep(6_000)
                up.post(tap: .cghidEventTap)
            }
        }
        charsSent += 1
        if delayMs > 0 {
            usleep(useconds_t(delayMs * 1_000))
        }
    }

    let fmAfter = try verifyExpectedPid(nil)
    try emitJSON([
        "command": "type",
        "timestamp_utc": iso8601UTC(),
        "characters_sent": charsSent,
        "delay_ms": delayMs,
        "frontmost_after": fmAfter
    ])
}

// MARK: - Subcommand 6: menu

func formatMenuShortcut(cmdChar: String, cmdGlyph: Int?, modifiers: Int?) -> String {
    let glyphMap: [Int: String] = [
        2: "Tab", 4: "Enter", 11: "Return", 23: "Delete", 27: "Escape",
        98: "PageUp", 100: "Left", 101: "Right", 104: "Up", 106: "Down", 107: "PageDown"
    ]
    let keyPart: String
    if !cmdChar.isEmpty {
        keyPart = cmdChar
    } else if let g = cmdGlyph, let mapped = glyphMap[g] {
        keyPart = mapped
    } else {
        return ""
    }
    let mask = modifiers ?? 0
    var parts: [String] = []
    if (mask & 4) != 0 { parts.append("Ctrl") }
    if (mask & 2) != 0 { parts.append("Opt") }
    if (mask & 1) != 0 { parts.append("Shift") }
    if (mask & 8) == 0 { parts.append("Cmd") }
    parts.append(keyPart)
    return parts.joined(separator: "+")
}

func normalizeMenuTitle(_ s: String) -> String {
    s.trimmingCharacters(in: .whitespacesAndNewlines)
        .replacingOccurrences(of: "…", with: "...")
        .lowercased()
}

func collectMenuItems(menuElement: AXUIElement, prefix: [String], depth: Int, out: inout [[String: Any]]) {
    guard depth < 6 else { return }
    let children = axChildren(menuElement)
    for child in children {
        let role = axString(child, kAXRoleAttribute)
        if role == "AXMenu" {
            collectMenuItems(menuElement: child, prefix: prefix, depth: depth + 1, out: &out)
            continue
        }
        let title = axString(child, kAXTitleAttribute)
        if title.isEmpty { continue }
        let enabled = axBool(child, kAXEnabledAttribute, defaultVal: true)
        let markChar = axString(child, kAXMenuItemMarkCharAttribute)
        let cmdChar = axString(child, kAXMenuItemCmdCharAttribute)
        let cmdGlyph = axInt(child, kAXMenuItemCmdGlyphAttribute)
        let cmdModifiers = axInt(child, kAXMenuItemCmdModifiersAttribute)
        let subChildren = axChildren(child)
        let subMenu = subChildren.first(where: { axString($0, kAXRoleAttribute) == "AXMenu" })

        let fullPath = prefix + [title]
        let pathStr = fullPath.joined(separator: " > ")
        var entry: [String: Any] = [
            "path": pathStr,
            "title": title,
            "enabled": enabled,
            "mark_char": markChar,
            "cmd_char": cmdChar,
            "shortcut": formatMenuShortcut(cmdChar: cmdChar, cmdGlyph: cmdGlyph, modifiers: cmdModifiers),
            "has_submenu": subMenu != nil
        ]
        if let m = cmdModifiers { entry["cmd_modifiers"] = m }
        if let g = cmdGlyph { entry["cmd_glyph"] = g }
        out.append(entry)

        if let sub = subMenu {
            collectMenuItems(menuElement: sub, prefix: fullPath, depth: depth + 1, out: &out)
        }
    }
}

func findMenuItemByPath(menuBar: AXUIElement, segments: [String]) -> AXUIElement? {
    guard !segments.isEmpty else { return nil }
    var currentContainer = menuBar
    var matchedElement: AXUIElement?

    for (idx, rawSeg) in segments.enumerated() {
        let target = normalizeMenuTitle(rawSeg)
        let children = axChildren(currentContainer)
        var candidates: [AXUIElement] = []
        for child in children {
            if axString(child, kAXRoleAttribute) == "AXMenu" {
                candidates.append(contentsOf: axChildren(child))
            } else {
                candidates.append(child)
            }
        }
        guard let found = candidates.first(where: { normalizeMenuTitle(axString($0, kAXTitleAttribute)) == target }) else {
            return nil
        }
        matchedElement = found
        if idx < segments.count - 1 {
            let subChildren = axChildren(found)
            guard let subMenu = subChildren.first(where: { axString($0, kAXRoleAttribute) == "AXMenu" }) else {
                return nil
            }
            currentContainer = subMenu
        }
    }
    return matchedElement
}

@MainActor
func runMenu(_ args: ParsedArgs) throws {
    try requireAccessibility()
    guard let pid = try args.int32("pid") else {
        throw CLIError(.usageError, "Missing required --pid PID")
    }
    let appEl = AXUIElementCreateApplication(pid)
    guard let rawBar = axCopyAttr(appEl, kAXMenuBarAttribute),
          CFGetTypeID(rawBar) == AXUIElementGetTypeID() else {
        throw CLIError(.runtimeError, "Unable to read AXMenuBar for pid \(pid)")
    }
    let menuBar = rawBar as! AXUIElement

    if let pathArg = args.string("path"), !args.bool("list") {
        let segments = pathArg.split(separator: ">").map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        guard !segments.isEmpty else {
            throw CLIError(.usageError, "Empty --path value")
        }
        guard let item = findMenuItemByPath(menuBar: menuBar, segments: segments) else {
            throw CLIError(.runtimeError, "Menu item not found: \(pathArg)")
        }
        let enabled = axBool(item, kAXEnabledAttribute, defaultVal: true)
        let title = axString(item, kAXTitleAttribute)
        let shortcut = formatMenuShortcut(
            cmdChar: axString(item, kAXMenuItemCmdCharAttribute),
            cmdGlyph: axInt(item, kAXMenuItemCmdGlyphAttribute),
            modifiers: axInt(item, kAXMenuItemCmdModifiersAttribute)
        )
        guard enabled else {
            throw CLIError(
                .runtimeError,
                "Menu item is disabled: \(pathArg)",
                details: ["path": pathArg, "title": title, "enabled": false, "shortcut": shortcut]
            )
        }
        let err = AXUIElementPerformAction(item, kAXPressAction as CFString)
        guard err == .success else {
            throw CLIError(.runtimeError, "AXPress failed on menu item '\(pathArg)' with AXError \(err.rawValue)")
        }
        try emitJSON([
            "command": "menu",
            "mode": "press",
            "timestamp_utc": iso8601UTC(),
            "pid": Int(pid),
            "path": segments.joined(separator: " > "),
            "title": title,
            "shortcut": shortcut,
            "enabled": true,
            "pressed": true
        ])
    } else {
        var items: [[String: Any]] = []
        collectMenuItems(menuElement: menuBar, prefix: [], depth: 0, out: &items)
        try emitJSON([
            "command": "menu",
            "mode": "list",
            "timestamp_utc": iso8601UTC(),
            "pid": Int(pid),
            "count": items.count,
            "items": items
        ])
    }
}

// MARK: - Subcommand 7: open-with

@MainActor
func runOpenWith(_ args: ParsedArgs) async throws {
    _ = NSApplication.shared
    let filePath = try args.requireString("file")
    let fileURL = URL(fileURLWithPath: filePath).standardizedFileURL
    guard FileManager.default.fileExists(atPath: fileURL.path) else {
        throw CLIError(.runtimeError, "File does not exist: \(fileURL.path)")
    }

    if args.bool("reveal-finder") {
        NSWorkspace.shared.activateFileViewerSelecting([fileURL])
        try emitJSON([
            "command": "open-with",
            "mode": "reveal_finder",
            "timestamp_utc": iso8601UTC(),
            "file": fileURL.path
        ])
        return
    }

    let appPath = try args.requireString("app")
    let appURL = URL(fileURLWithPath: appPath).standardizedFileURL
    guard FileManager.default.fileExists(atPath: appURL.path) else {
        throw CLIError(.runtimeError, "Application bundle does not exist: \(appURL.path)")
    }

    let config = NSWorkspace.OpenConfiguration()
    config.activates = true

    let runningApp: NSRunningApplication = try await withCheckedThrowingContinuation { cont in
        NSWorkspace.shared.open([fileURL], withApplicationAt: appURL, configuration: config) { app, err in
            if let err = err {
                cont.resume(throwing: CLIError(.runtimeError, "NSWorkspace open failed: \(err.localizedDescription)"))
            } else if let app = app {
                cont.resume(returning: app)
            } else {
                cont.resume(throwing: CLIError(.runtimeError, "NSWorkspace open returned nil application"))
            }
        }
    }

    let launchedBundlePath = runningApp.bundleURL?.standardizedFileURL.path ?? ""
    let pid = runningApp.processIdentifier
    let execPath = readProcessPath(pid)
    try emitJSON([
        "command": "open-with",
        "mode": "open",
        "timestamp_utc": iso8601UTC(),
        "requested_app": appURL.path,
        "file": fileURL.path,
        "pid": Int(pid),
        "bundle_id": runningApp.bundleIdentifier ?? "",
        "launched_bundle_url": launchedBundlePath,
        "executable_path": execPath.isEmpty ? (runningApp.executableURL?.path ?? "") : execPath,
        "bundle_identity_matched": launchedBundlePath == appURL.path
    ])
}

// MARK: - Subcommand 8: capture-audio

@available(macOS 13.0, *)
final class AudioStreamCollector: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    let queue = DispatchQueue(label: "MacDesktopCU.audio")
    let targetSampleRate: Int
    let targetChannels: Int = 2

    private var pcmInterleaved: [Int16] = []
    private var sumSquares: Double = 0.0
    private var totalScalarSamples: Int = 0
    private var peakAbs: Double = 0.0
    private var receivedSampleFrames: Int = 0
    private var observedSampleRate: Int = 0
    private var streamError: Error?

    init(sampleRate: Int) {
        self.targetSampleRate = sampleRate
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        queue.async {
            if self.streamError == nil {
                self.streamError = error
            }
        }
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sample: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .audio, CMSampleBufferDataIsReady(sample) else { return }
        guard let fmtDesc = CMSampleBufferGetFormatDescription(sample),
              let asbdPtr = CMAudioFormatDescriptionGetStreamBasicDescription(fmtDesc) else { return }
        let asbd = asbdPtr.pointee
        if asbd.mSampleRate > 0 && observedSampleRate == 0 {
            observedSampleRate = Int(asbd.mSampleRate.rounded())
        }
        let numFrames = Int(CMSampleBufferGetNumSamples(sample))
        guard numFrames > 0 else { return }

        var neededSize = 0
        CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
            sample,
            bufferListSizeNeededOut: &neededSize,
            bufferListOut: nil,
            bufferListSize: 0,
            blockBufferAllocator: nil,
            blockBufferMemoryAllocator: nil,
            flags: 0,
            blockBufferOut: nil
        )
        guard neededSize > 0 else { return }

        let rawPtr = UnsafeMutableRawPointer.allocate(
            byteCount: neededSize,
            alignment: MemoryLayout<AudioBufferList>.alignment
        )
        defer { rawPtr.deallocate() }
        let ablPtr = rawPtr.assumingMemoryBound(to: AudioBufferList.self)

        var blockBuffer: CMBlockBuffer?
        let status = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
            sample,
            bufferListSizeNeededOut: nil,
            bufferListOut: ablPtr,
            bufferListSize: neededSize,
            blockBufferAllocator: nil,
            blockBufferMemoryAllocator: nil,
            flags: kCMSampleBufferFlag_AudioBufferList_Assure16ByteAlignment,
            blockBufferOut: &blockBuffer
        )
        guard status == noErr else { return }

        let buffers = UnsafeMutableAudioBufferListPointer(ablPtr)
        guard !buffers.isEmpty else { return }

        let isFloat = (asbd.mFormatFlags & kAudioFormatFlagIsFloat) != 0
        let isNonInterleaved = (asbd.mFormatFlags & kAudioFormatFlagIsNonInterleaved) != 0
        let bits = Int(asbd.mBitsPerChannel)
        let chCount = max(1, Int(asbd.mChannelsPerFrame))

        var frameLeft = [Float](repeating: 0, count: numFrames)
        var frameRight = [Float](repeating: 0, count: numFrames)

        if isFloat && bits == 32 {
            if isNonInterleaved {
                if let ptr0 = buffers[0].mData?.assumingMemoryBound(to: Float.self) {
                    let avail = min(numFrames, Int(buffers[0].mDataByteSize) / MemoryLayout<Float>.size)
                    for i in 0..<avail { frameLeft[i] = ptr0[i] }
                }
                if buffers.count >= 2, let ptr1 = buffers[1].mData?.assumingMemoryBound(to: Float.self) {
                    let avail = min(numFrames, Int(buffers[1].mDataByteSize) / MemoryLayout<Float>.size)
                    for i in 0..<avail { frameRight[i] = ptr1[i] }
                } else {
                    frameRight = frameLeft
                }
            } else if let ptr = buffers[0].mData?.assumingMemoryBound(to: Float.self) {
                let availFrames = min(numFrames, Int(buffers[0].mDataByteSize) / (MemoryLayout<Float>.size * chCount))
                for i in 0..<availFrames {
                    frameLeft[i] = ptr[i * chCount]
                    frameRight[i] = chCount >= 2 ? ptr[i * chCount + 1] : frameLeft[i]
                }
            }
        } else if !isFloat && bits == 16 {
            let norm: Float = 1.0 / 32768.0
            if isNonInterleaved {
                if let ptr0 = buffers[0].mData?.assumingMemoryBound(to: Int16.self) {
                    let avail = min(numFrames, Int(buffers[0].mDataByteSize) / MemoryLayout<Int16>.size)
                    for i in 0..<avail { frameLeft[i] = Float(ptr0[i]) * norm }
                }
                if buffers.count >= 2, let ptr1 = buffers[1].mData?.assumingMemoryBound(to: Int16.self) {
                    let avail = min(numFrames, Int(buffers[1].mDataByteSize) / MemoryLayout<Int16>.size)
                    for i in 0..<avail { frameRight[i] = Float(ptr1[i]) * norm }
                } else {
                    frameRight = frameLeft
                }
            } else if let ptr = buffers[0].mData?.assumingMemoryBound(to: Int16.self) {
                let availFrames = min(numFrames, Int(buffers[0].mDataByteSize) / (MemoryLayout<Int16>.size * chCount))
                for i in 0..<availFrames {
                    frameLeft[i] = Float(ptr[i * chCount]) * norm
                    frameRight[i] = chCount >= 2 ? Float(ptr[i * chCount + 1]) * norm : frameLeft[i]
                }
            }
        } else {
            return
        }

        pcmInterleaved.reserveCapacity(pcmInterleaved.count + numFrames * 2)
        for i in 0..<numFrames {
            let l = Double(max(-1.0, min(1.0, frameLeft[i])))
            let r = Double(max(-1.0, min(1.0, frameRight[i])))
            sumSquares += l * l + r * r
            peakAbs = max(peakAbs, abs(l), abs(r))
            totalScalarSamples += 2
            let l16 = Int16(max(-32768, min(32767, Int((l * 32767.0).rounded()))))
            let r16 = Int16(max(-32768, min(32767, Int((r * 32767.0).rounded()))))
            pcmInterleaved.append(l16)
            pcmInterleaved.append(r16)
        }
        receivedSampleFrames += numFrames
    }

    func finalizeStatsAndSamples(fallbackDurationS: Double) -> (
        samples: [Int16],
        sampleRate: Int,
        receivedFrames: Int,
        rmsDbfs: Double,
        peakDbfs: Double,
        activeFrameRatio: Double,
        allSilent: Bool,
        error: Error?
    ) {
        queue.sync {
            let effectiveRate = observedSampleRate > 0 ? observedSampleRate : targetSampleRate
            let outSamples: [Int16]
            if pcmInterleaved.isEmpty {
                let silentFrames = max(1, Int((fallbackDurationS * Double(effectiveRate)).rounded()))
                outSamples = [Int16](repeating: 0, count: silentFrames * targetChannels)
            } else {
                outSamples = pcmInterleaved
            }

            let rmsLinear = totalScalarSamples > 0 ? sqrt(sumSquares / Double(totalScalarSamples)) : 0.0
            let rmsDbfs = rmsLinear > 1e-6 ? max(-120.0, 20.0 * log10(rmsLinear)) : -120.0
            let peakDbfs = peakAbs > 1e-6 ? max(-120.0, 20.0 * log10(peakAbs)) : -120.0

            // Compute 20 ms window active ratio (> -60 dBFS => rms > 0.001)
            let windowFrames = max(1, effectiveRate / 50)
            let windowScalars = windowFrames * targetChannels
            let totalWindows = max(1, outSamples.count / windowScalars)
            var activeWindows = 0
            for w in 0..<totalWindows {
                let start = w * windowScalars
                let end = min(outSamples.count, start + windowScalars)
                if end <= start { continue }
                var ss = 0.0
                for idx in start..<end {
                    let s = Double(outSamples[idx]) / 32768.0
                    ss += s * s
                }
                let wRms = sqrt(ss / Double(end - start))
                if wRms > 0.001 {
                    activeWindows += 1
                }
            }
            let ratio = Double(activeWindows) / Double(totalWindows)
            let allSilent = (activeWindows == 0) || (peakDbfs <= -60.0)
            return (outSamples, effectiveRate, receivedSampleFrames, rmsDbfs, peakDbfs, ratio, allSilent, streamError)
        }
    }
}

func buildPcmWavData(samples: [Int16], sampleRate: Int, channels: Int) -> Data {
    let dataSize = UInt32(samples.count * MemoryLayout<Int16>.size)
    let riffSize = UInt32(36) + dataSize
    let byteRate = UInt32(sampleRate * channels * 2)
    let blockAlign = UInt16(channels * 2)
    let bitsPerSample = UInt16(16)
    let audioFormat = UInt16(1)
    let numChannels = UInt16(channels)
    let sr = UInt32(sampleRate)

    var data = Data(capacity: 44 + Int(dataSize))
    func appendLE<T: FixedWidthInteger>(_ v: T) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    data.append(contentsOf: "RIFF".utf8)
    appendLE(riffSize)
    data.append(contentsOf: "WAVE".utf8)
    data.append(contentsOf: "fmt ".utf8)
    appendLE(UInt32(16))
    appendLE(audioFormat)
    appendLE(numChannels)
    appendLE(sr)
    appendLE(byteRate)
    appendLE(blockAlign)
    appendLE(bitsPerSample)
    data.append(contentsOf: "data".utf8)
    appendLE(dataSize)
    for sample in samples {
        appendLE(sample)
    }
    return data
}

@available(macOS 13.0, *)
@MainActor
func runCaptureAudio(_ args: ParsedArgs) async throws {
    _ = NSApplication.shared
    guard CGPreflightScreenCaptureAccess() else {
        throw CLIError(.permissionDenied, "Screen Recording permission is not granted (required for ScreenCaptureKit audio capture).")
    }

    let durationS = try args.requireDouble("duration-s")
    guard durationS >= 0.2 && durationS <= 300.0 else {
        throw CLIError(.usageError, "--duration-s must be between 0.2 and 300.0")
    }
    let outPath = try args.requireString("out")
    let sampleRate = try args.int("sample-rate") ?? 48000
    guard sampleRate == 48000 || sampleRate == 44100 || sampleRate == 24000 || sampleRate == 16000 else {
        throw CLIError(.usageError, "Unsupported --sample-rate \(sampleRate); use 48000, 44100, 24000, or 16000")
    }
    let bundlePrefix = args.string("bundle-id")?.lowercased()
    let targetPid = try args.int32("pid")

    let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: false)
    guard let display = content.displays.first else {
        throw CLIError(.runtimeError, "No active display available for ScreenCaptureKit audio capture")
    }

    let filter: SCContentFilter
    var matchedApps: [[String: Any]] = []
    if bundlePrefix != nil || targetPid != nil {
        let apps = content.applications.filter { app in
            if let tp = targetPid, app.processID != tp { return false }
            if let bp = bundlePrefix, !app.bundleIdentifier.lowercased().hasPrefix(bp) { return false }
            return true
        }
        guard !apps.isEmpty else {
            throw CLIError(.runtimeError, "No running application matched --bundle-id / --pid for audio capture")
        }
        matchedApps = apps.map { [
            "pid": Int($0.processID),
            "bundle_id": $0.bundleIdentifier,
            "application_name": $0.applicationName
        ] }
        filter = SCContentFilter(display: display, including: apps, exceptingWindows: [])
    } else {
        filter = SCContentFilter(display: display, excludingApplications: [], exceptingWindows: [])
    }

    let config = SCStreamConfiguration()
    config.capturesAudio = true
    config.excludesCurrentProcessAudio = true
    config.sampleRate = sampleRate
    config.channelCount = 2
    config.width = 64
    config.height = 64
    config.minimumFrameInterval = CMTime(value: 1, timescale: 2)

    let collector = AudioStreamCollector(sampleRate: sampleRate)
    let stream = SCStream(filter: filter, configuration: config, delegate: collector)
    try stream.addStreamOutput(collector, type: .audio, sampleHandlerQueue: collector.queue)
    try await stream.startCapture()
    try await Task.sleep(nanoseconds: UInt64(durationS * 1_000_000_000.0))
    try await stream.stopCapture()

    let stats = collector.finalizeStatsAndSamples(fallbackDurationS: durationS)
    if let err = stats.error {
        throw CLIError(.runtimeError, "Audio capture stream error: \(err.localizedDescription)")
    }

    let wavData = buildPcmWavData(samples: stats.samples, sampleRate: stats.sampleRate, channels: 2)
    let outURL = URL(fileURLWithPath: outPath)
    try FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
    try wavData.write(to: outURL, options: .atomic)
    let actualDuration = Double(stats.samples.count / 2) / Double(stats.sampleRate)

    try emitJSON([
        "command": "capture-audio",
        "timestamp_utc": iso8601UTC(),
        "out": outURL.path,
        "requested_duration_s": durationS,
        "duration_s": actualDuration,
        "sample_rate": stats.sampleRate,
        "channels": 2,
        "received_sample_frames": stats.receivedFrames,
        "rms_dbfs": stats.rmsDbfs,
        "peak_dbfs": stats.peakDbfs,
        "active_frame_ratio": stats.activeFrameRatio,
        "all_silent": stats.allSilent,
        "matched_apps": matchedApps,
        "sha256": sha256Hex(data: wavData)
    ])
}

// MARK: - Subcommand 9: watchdog

final class WatchdogStopFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var _stopped = false

    var stopped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _stopped
    }

    func stop() {
        lock.lock()
        _stopped = true
        lock.unlock()
    }
}

func runWatchdog(_ args: ParsedArgs) throws {
    let prefixRaw = args.string("process-prefix") ?? ""
    let prefix = prefixRaw.lowercased()
    let explicitPid = try args.int32("pid")
    guard !prefix.isEmpty || explicitPid != nil else {
        throw CLIError(.usageError, "watchdog requires --process-prefix PREFIX and/or --pid PID")
    }

    let intervalMs = max(100, try args.int("interval-ms") ?? 1000)
    let warnRssGb = try args.double("warn-rss-gb") ?? 10.0
    let stopRssGb = try args.double("stop-rss-gb") ?? 14.0
    let stopSwapGb = try args.double("stop-swap-gb") ?? 8.0
    let warnSwapGb = try args.double("warn-swap-gb") ?? (stopSwapGb * 0.5)
    let maxSeconds = try args.double("max-seconds") ?? 0.0
    let exitOnWarn = args.bool("exit-on-warn")
    let outPath = try args.requireString("out")
    let sentinelPath = args.string("sentinel-out")

    let outURL = URL(fileURLWithPath: outPath)
    try FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
    if !FileManager.default.fileExists(atPath: outURL.path) {
        FileManager.default.createFile(atPath: outURL.path, contents: nil)
    }
    let outHandle = try FileHandle(forWritingTo: outURL)
    defer { try? outHandle.close() }
    try outHandle.seekToEnd()

    let stopFlag = WatchdogStopFlag()
    signal(SIGINT, SIG_IGN)
    signal(SIGTERM, SIG_IGN)
    let sigIntSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: DispatchQueue.global())
    sigIntSource.setEventHandler { stopFlag.stop() }
    sigIntSource.resume()
    let sigTermSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: DispatchQueue.global())
    sigTermSource.setEventHandler { stopFlag.stop() }
    sigTermSource.resume()
    defer {
        sigIntSource.cancel()
        sigTermSource.cancel()
    }

    let selfPid = getpid()
    let startUptime = ProcessInfo.processInfo.systemUptime
    let warnRssBytes = UInt64(max(0.0, warnRssGb) * 1_073_741_824.0)
    let stopRssBytes = UInt64(max(0.0, stopRssGb) * 1_073_741_824.0)
    let warnSwapBytes = UInt64(max(0.0, warnSwapGb) * 1_073_741_824.0)
    let stopSwapBytes = UInt64(max(0.0, stopSwapGb) * 1_073_741_824.0)

    var trackedPids: Set<pid_t> = []
    if let ep = explicitPid { trackedPids.insert(ep) }
    var activePids: Set<pid_t> = []
    var sampleCount = 0
    var maxPhysFootprint: UInt64 = 0
    var maxSwapUsed: UInt64 = 0
    var lastState = "ok"
    var triggeredStop = false
    var unexpectedExits: [[String: Any]] = []

    while !stopFlag.stopped {
        let allPids = listAllPids()
        var currentMatched: Set<pid_t> = []
        var parentMap: [pid_t: pid_t] = [:]

        // First pass: direct match on explicit PID or process-prefix
        for pid in allPids {
            if pid == selfPid && explicitPid != selfPid { continue }
            if let ep = explicitPid, pid == ep {
                currentMatched.insert(pid)
                continue
            }
            if !prefix.isEmpty {
                let p = readProcessPath(pid)
                let base = (p as NSString).lastPathComponent.lowercased()
                if base.hasPrefix(prefix) {
                    currentMatched.insert(pid)
                    continue
                }
                if let app = NSRunningApplication(processIdentifier: pid) {
                    let bid = (app.bundleIdentifier ?? "").lowercased()
                    let lname = (app.localizedName ?? "").lowercased()
                    if bid.hasPrefix(prefix) || lname.hasPrefix(prefix) {
                        currentMatched.insert(pid)
                        continue
                    }
                }
            }
        }

        // Second pass: include direct children of any matched or previously tracked PID
        let parentSeed = currentMatched.union(trackedPids)
        if !parentSeed.isEmpty {
            for pid in allPids where !currentMatched.contains(pid) {
                if pid == selfPid && explicitPid != selfPid { continue }
                if let ppid = readProcessParentPid(pid) {
                    parentMap[pid] = ppid
                    if parentSeed.contains(ppid) {
                        currentMatched.insert(pid)
                    }
                }
            }
        }

        let appeared = currentMatched.subtracting(activePids).sorted()
        let exited = activePids.subtracting(currentMatched).sorted()
        let nowIso = iso8601UTC()
        for exPid in exited {
            unexpectedExits.append([
                "pid": Int(exPid),
                "timestamp_utc": nowIso
            ])
        }
        trackedPids.formUnion(currentMatched)
        activePids = currentMatched

        var totalPhysFootprint: UInt64 = 0
        var totalResident: UInt64 = 0
        var procEntries: [[String: Any]] = []
        for pid in currentMatched.sorted() {
            let p = readProcessPath(pid)
            let ru = readProcessRusage(pid)
            let fp = ru?.ri_phys_footprint ?? 0
            let rss = ru?.ri_resident_size ?? 0
            totalPhysFootprint &+= fp
            totalResident &+= rss
            procEntries.append([
                "pid": Int(pid),
                "executable_path": p,
                "phys_footprint_bytes": fp,
                "resident_size_bytes": rss
            ])
        }

        let swap = readSwapUsage()
        let swapUsed = (swap["used_bytes"] as? UInt64) ?? 0
        let swapTotal = (swap["total_bytes"] as? UInt64) ?? 0
        maxPhysFootprint = max(maxPhysFootprint, totalPhysFootprint)
        maxSwapUsed = max(maxSwapUsed, swapUsed)

        var reasons: [String] = []
        var state = "ok"
        if totalPhysFootprint >= stopRssBytes {
            state = "stop"
            reasons.append(String(format: "phys_footprint %.2f GiB >= stop %.2f GiB", Double(totalPhysFootprint) / 1_073_741_824.0, stopRssGb))
        }
        if swapUsed >= stopSwapBytes {
            state = "stop"
            reasons.append(String(format: "swap_used %.2f GiB >= stop %.2f GiB", Double(swapUsed) / 1_073_741_824.0, stopSwapGb))
        }
        if state != "stop" {
            if totalPhysFootprint >= warnRssBytes {
                state = "warn"
                reasons.append(String(format: "phys_footprint %.2f GiB >= warn %.2f GiB", Double(totalPhysFootprint) / 1_073_741_824.0, warnRssGb))
            }
            if swapUsed >= warnSwapBytes {
                state = "warn"
                reasons.append(String(format: "swap_used %.2f GiB >= warn %.2f GiB", Double(swapUsed) / 1_073_741_824.0, warnSwapGb))
            }
        }
        lastState = state

        let sample: [String: Any] = [
            "timestamp_utc": nowIso,
            "elapsed_s": ProcessInfo.processInfo.systemUptime - startUptime,
            "state": state,
            "reasons": reasons,
            "total_phys_footprint_bytes": totalPhysFootprint,
            "total_phys_footprint_gb": Double(totalPhysFootprint) / 1_073_741_824.0,
            "total_resident_bytes": totalResident,
            "swap_used_bytes": swapUsed,
            "swap_used_gb": Double(swapUsed) / 1_073_741_824.0,
            "swap_total_bytes": swapTotal,
            "appeared_pids": appeared.map { Int($0) },
            "exited_pids": exited.map { Int($0) },
            "processes": procEntries
        ]
        var lineData = try encodeJSON(sample, pretty: false)
        lineData.append(Data("\n".utf8))
        outHandle.write(lineData)
        try? outHandle.synchronize()
        sampleCount += 1

        if state == "warn" || state == "stop" {
            if let sp = sentinelPath {
                let sentinelPayload: [String: Any] = [
                    "timestamp_utc": nowIso,
                    "state": state,
                    "triggered": (state == "stop") || (exitOnWarn && state == "warn"),
                    "should_pause": true,
                    "should_stop": state == "stop",
                    "reasons": reasons,
                    "total_phys_footprint_bytes": totalPhysFootprint,
                    "total_phys_footprint_gb": Double(totalPhysFootprint) / 1_073_741_824.0,
                    "swap_used_bytes": swapUsed,
                    "swap_used_gb": Double(swapUsed) / 1_073_741_824.0,
                    "thresholds": [
                        "warn_rss_gb": warnRssGb,
                        "stop_rss_gb": stopRssGb,
                        "warn_swap_gb": warnSwapGb,
                        "stop_swap_gb": stopSwapGb
                    ],
                    "processes": procEntries
                ]
                let sURL = URL(fileURLWithPath: sp)
                try FileManager.default.createDirectory(at: sURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                let sData = try encodeJSON(sentinelPayload, pretty: true)
                try sData.write(to: sURL, options: .atomic)
            }
            if state == "stop" || (exitOnWarn && state == "warn") {
                triggeredStop = true
                break
            }
        }

        if maxSeconds > 0 && (ProcessInfo.processInfo.systemUptime - startUptime) >= maxSeconds {
            break
        }
        usleep(useconds_t(intervalMs * 1_000))
    }

    let summary: [String: Any] = [
        "command": "watchdog",
        "timestamp_utc": iso8601UTC(),
        "out": outURL.path,
        "sentinel_out": sentinelPath ?? "",
        "samples": sampleCount,
        "final_state": lastState,
        "triggered_circuit_breaker": triggeredStop,
        "max_phys_footprint_bytes": maxPhysFootprint,
        "max_phys_footprint_gb": Double(maxPhysFootprint) / 1_073_741_824.0,
        "max_swap_used_bytes": maxSwapUsed,
        "max_swap_used_gb": Double(maxSwapUsed) / 1_073_741_824.0,
        "tracked_pids": trackedPids.sorted().map { Int($0) },
        "unexpected_exits": unexpectedExits
    ]
    try emitJSON(summary)
    if triggeredStop {
        exit(ExitCode.watchdogTriggered.rawValue)
    }
}

// MARK: - Subcommand 10: harvest-crashes

func parseIpsReport(url: URL) -> [String: Any] {
    var record: [String: Any] = [
        "path": url.path,
        "filename": url.lastPathComponent,
        "sha256": sha256Hex(fileURL: url) ?? ""
    ]
    if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
       let mtime = attrs[.modificationDate] as? Date {
        record["mtime_utc"] = iso8601UTC(mtime)
    }
    guard let raw = try? String(contentsOf: url, encoding: .utf8) else {
        return record
    }
    if let nlIdx = raw.firstIndex(of: "\n") {
        let headerStr = String(raw[..<nlIdx])
        let bodyStr = String(raw[raw.index(after: nlIdx)...])
        if let hData = headerStr.data(using: .utf8),
           let hObj = try? JSONSerialization.jsonObject(with: hData) as? [String: Any] {
            record["app_name"] = hObj["app_name"] ?? ""
            record["app_version"] = hObj["app_version"] ?? ""
            record["bug_type"] = hObj["bug_type"] ?? ""
            record["timestamp"] = hObj["timestamp"] ?? ""
            record["incident_id"] = hObj["incident_id"] ?? ""
        }
        if let bData = bodyStr.data(using: .utf8),
           let bObj = try? JSONSerialization.jsonObject(with: bData) as? [String: Any] {
            if let procName = bObj["procName"] as? String { record["proc_name"] = procName }
            if let procPath = bObj["procPath"] as? String { record["proc_path"] = procPath }
            if let pid = bObj["pid"] as? Int { record["pid"] = pid }
            if let exc = bObj["exception"] as? [String: Any] { record["exception"] = exc }
            if let term = bObj["termination"] as? [String: Any] { record["termination"] = term }
            if let reason = bObj["jetsamReason"] as? String { record["jetsam_reason"] = reason }
        }
    }
    return record
}

func runLogShowJSON(startUTC: String, predicate: String) -> [[String: Any]] {
    let res = runSubprocess(
        executable: "/usr/bin/log",
        arguments: ["show", "--start", startUTC, "--style", "json", "--info", "--predicate", predicate],
        timeoutSeconds: 30.0
    )
    guard res.exitCode == 0, !res.timedOut, !res.stdout.isEmpty else {
        return []
    }
    guard let arr = try? JSONSerialization.jsonObject(with: res.stdout) as? [[String: Any]] else {
        return []
    }
    return arr
}

func runHarvestCrashes(_ args: ParsedArgs) throws {
    let sinceRaw = try args.requireString("since")
    guard let sinceDate = parseISO8601(sinceRaw) else {
        throw CLIError(.usageError, "Invalid --since ISO8601 timestamp: \(sinceRaw)")
    }
    let processPrefix = try args.requireString("process-prefix")
    let prefixLower = processPrefix.lowercased()

    var pidSet: Set<Int> = []
    if let pidsRaw = args.string("pids"), !pidsRaw.isEmpty {
        for token in pidsRaw.split(separator: ",") {
            let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
            if let v = Int(trimmed) {
                pidSet.insert(v)
            } else if !trimmed.isEmpty {
                throw CLIError(.usageError, "Invalid PID in --pids: \(trimmed)")
            }
        }
    }

    let fm = FileManager.default
    let homeDir = fm.homeDirectoryForCurrentUser.path
    let reportDirs = [
        "\(homeDir)/Library/Logs/DiagnosticReports",
        "/Library/Logs/DiagnosticReports"
    ]

    var ipsReports: [[String: Any]] = []
    for dir in reportDirs {
        guard let entries = try? fm.contentsOfDirectory(atPath: dir) else { continue }
        for name in entries {
            let lower = name.lowercased()
            guard lower.hasSuffix(".ips") || lower.hasSuffix(".crash") || lower.hasSuffix(".diag") else { continue }
            let url = URL(fileURLWithPath: dir).appendingPathComponent(name)
            guard let attrs = try? fm.attributesOfItem(atPath: url.path),
                  let mtime = attrs[.modificationDate] as? Date,
                  mtime >= sinceDate else { continue }

            let parsed = parseIpsReport(url: url)
            let appName = (parsed["app_name"] as? String ?? "").lowercased()
            let procName = (parsed["proc_name"] as? String ?? "").lowercased()
            let procBase = ((parsed["proc_path"] as? String ?? "") as NSString).lastPathComponent.lowercased()
            let reportPid = parsed["pid"] as? Int
            let isJetsam = lower.hasPrefix("jetsamevent") || (parsed["bug_type"] as? String == "298")

            var matched = lower.hasPrefix(prefixLower)
                || appName.hasPrefix(prefixLower)
                || procName.hasPrefix(prefixLower)
                || procBase.hasPrefix(prefixLower)
                || (reportPid != nil && pidSet.contains(reportPid!))

            if !matched && isJetsam {
                if let rawText = try? String(contentsOf: url, encoding: .utf8).lowercased() {
                    if rawText.contains(prefixLower) {
                        matched = true
                    } else {
                        for p in pidSet where rawText.contains("\"\(p)\"") || rawText.contains(": \(p)") {
                            matched = true
                            break
                        }
                    }
                }
            }

            if matched {
                ipsReports.append(parsed)
            }
        }
    }

    // Format UTC timestamp accepted by `/usr/bin/log show --start`
    let df = DateFormatter()
    df.locale = Locale(identifier: "en_US_POSIX")
    df.timeZone = TimeZone(secondsFromGMT: 0)
    df.dateFormat = "yyyy-MM-dd HH:mm:ss+0000"
    let logStartStr = df.string(from: sinceDate)

    // 1. Kernel memorystatus / XNU / jetsam / low-swap events (Default+ included via --info)
    let kernelPred = #"process == "kernel" AND (subsystem == "com.apple.xnu" OR eventMessage CONTAINS[c] "memorystatus" OR eventMessage CONTAINS[c] "jetsam" OR eventMessage CONTAINS[c] "low swap")"#
    let rawKernel = runLogShowJSON(startUTC: logStartStr, predicate: kernelPred)
    var kernelEvents: [[String: Any]] = []
    for entry in rawKernel {
        let msg = (entry["eventMessage"] as? String) ?? ""
        let lowerMsg = msg.lowercased()
        let cat = ((entry["category"] as? String) ?? "").lowercased()
        let sub = ((entry["subsystem"] as? String) ?? "").lowercased()

        let isMemStatus = (sub == "com.apple.xnu" && cat.contains("memorystatus"))
            || lowerMsg.contains("memorystatus")
            || lowerMsg.contains("jetsam")
            || lowerMsg.contains("low swap")
        guard isMemStatus else { continue }

        let mentionsTarget = lowerMsg.contains(prefixLower)
            || pidSet.contains(where: { lowerMsg.contains("[\($0)]") || lowerMsg.contains("pid \($0)") || lowerMsg.contains("(\($0))") })
        let isGlobalPressure = lowerMsg.contains("low swap") || lowerMsg.contains("killing") || lowerMsg.contains("jetsam")
        guard mentionsTarget || isGlobalPressure else { continue }

        kernelEvents.append([
            "timestamp": (entry["timestamp"] as? String) ?? "",
            "message_type": (entry["messageType"] as? String) ?? "",
            "process": "kernel",
            "subsystem": (entry["subsystem"] as? String) ?? "",
            "category": (entry["category"] as? String) ?? "",
            "event_message": msg,
            "mentions_target": mentionsTarget
        ])
    }

    // 2. launchd abnormal termination / signal exits (including non-.ips crashes)
    let launchdPred = #"process == "launchd" AND (eventMessage CONTAINS[c] "exited due to" OR eventMessage CONTAINS[c] "SIGSEGV" OR eventMessage CONTAINS[c] "SIGABRT" OR eventMessage CONTAINS[c] "SIGKILL" OR eventMessage CONTAINS[c] "SIGBUS" OR eventMessage CONTAINS[c] "SIGTRAP" OR eventMessage CONTAINS[c] "abnormal" OR eventMessage CONTAINS[c] "terminated")"#
    let rawLaunchd = runLogShowJSON(startUTC: logStartStr, predicate: launchdPred)
    var launchdEvents: [[String: Any]] = []
    for entry in rawLaunchd {
        let msg = (entry["eventMessage"] as? String) ?? ""
        let lowerMsg = msg.lowercased()
        let matchesPrefix = lowerMsg.contains(prefixLower)
        let matchesPid = pidSet.contains(where: {
            lowerMsg.contains("[\($0)]") || lowerMsg.contains("pid \($0)") || lowerMsg.contains("(\($0))") || lowerMsg.contains(": \($0)")
        })
        guard matchesPrefix || matchesPid else { continue }

        launchdEvents.append([
            "timestamp": (entry["timestamp"] as? String) ?? "",
            "message_type": (entry["messageType"] as? String) ?? "",
            "process": "launchd",
            "subsystem": (entry["subsystem"] as? String) ?? "",
            "category": (entry["category"] as? String) ?? "",
            "event_message": msg
        ])
    }

    let totalFindings = ipsReports.count + kernelEvents.count + launchdEvents.count
    let payload: [String: Any] = [
        "command": "harvest-crashes",
        "timestamp_utc": iso8601UTC(),
        "since": iso8601UTC(sinceDate),
        "process_prefix": processPrefix,
        "pids": pidSet.sorted(),
        "ips_reports": ipsReports,
        "kernel_memorystatus_events": kernelEvents,
        "launchd_events": launchdEvents,
        "total_findings": totalFindings,
        "has_crash_or_jetsam": !ipsReports.isEmpty || !launchdEvents.isEmpty || kernelEvents.contains(where: { ($0["mentions_target"] as? Bool) == true })
    ]

    if let outPath = args.string("out") {
        let outURL = URL(fileURLWithPath: outPath)
        try FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let data = try encodeJSON(payload, pretty: true)
        try data.write(to: outURL, options: .atomic)
    }
    try emitJSON(payload)
}

// MARK: - Subcommands 11-15: FP16 HDR/Burst Capture, Hover-Dwell, Display Modes & Native Media Probe

@available(macOS 15.0, *)
final class FP16FrameCollector: NSObject, SCStreamOutput, SCStreamDelegate {
    let queue = DispatchQueue(label: "RealUserAudit.fp16capture")
    let outDir: URL
    let limit: Int
    let pid: pid_t
    let windowID: CGWindowID
    let ownerID: String
    let size: CGSize
    let edr: CGFloat
    let motionOnly: Bool
    var count = 0
    var savedFiles: [String] = []
    var failure: Error?

    init(outDir: URL, limit: Int, owner: SCRunningApplication, windowID: CGWindowID, size: CGSize, edr: CGFloat, motionOnly: Bool) {
        self.outDir = outDir
        self.limit = limit
        self.pid = owner.processID
        self.ownerID = owner.bundleIdentifier
        self.windowID = windowID
        self.size = size
        self.edr = edr
        self.motionOnly = motionOnly
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        queue.async { self.failure = error }
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sample: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen, count < limit, failure == nil,
              let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
              let first = attachments.first,
              let status = first[.status] as? Int, status == SCFrameStatus.complete.rawValue,
              let buffer = sample.imageBuffer else { return }
        do {
            let w = CVPixelBufferGetWidth(buffer)
            let h = CVPixelBufferGetHeight(buffer)
            let stride = CVPixelBufferGetBytesPerRow(buffer)
            let seconds = sample.presentationTimeStamp.seconds
            guard w == Int(size.width), h == Int(size.height), stride >= w * 8, seconds.isFinite,
                  CVPixelBufferGetPixelFormatType(buffer) == kCVPixelFormatType_64RGBAHalf,
                  CVPixelBufferLockBaseAddress(buffer, .readOnly) == kCVReturnSuccess
            else {
                throw CLIError(.runtimeError, "Unexpected FP16 capture format or dimensions (\(w)x\(h))")
            }
            defer { CVPixelBufferUnlockBaseAddress(buffer, .readOnly) }
            guard let base = CVPixelBufferGetBaseAddress(buffer) else {
                throw CLIError(.runtimeError, "Empty CVPixelBuffer base address")
            }
            var data = Data(capacity: w * h * 8)
            for y in 0..<h {
                data.append(base.advanced(by: stride * y).assumingMemoryBound(to: UInt8.self), count: w * 8)
            }
            let stem = String(format: "%06d", 100000 + count)
            let rawURL = outDir.appendingPathComponent(stem).appendingPathExtension("rgba16f")
            let metaURL = outDir.appendingPathComponent(stem).appendingPathExtension("json")
            let meta: [String: Any] = [
                "width": w,
                "height": h,
                "seconds": seconds,
                "pid": Int(pid),
                "windowID": Int(windowID),
                "ownerBundleID": ownerID,
                "format": "linear709",
                "hdr": edr > 1.0,
                "edr": Double(edr),
                "requestedSpace": "extendedLinearSRGB",
                "motionOnly": motionOnly,
                "capture": "ScreenCaptureKit canonical HDR"
            ]
            try data.write(to: rawURL, options: .withoutOverwriting)
            let metaBytes = try encodeJSON(meta, pretty: false)
            try metaBytes.write(to: metaURL, options: .withoutOverwriting)
            savedFiles.append(rawURL.path)
            count += 1
        } catch {
            failure = error
        }
    }
}

@available(macOS 15.0, *)
@MainActor
func runCaptureFP16(_ args: ParsedArgs, motionOnly: Bool) async throws {
    guard CGPreflightScreenCaptureAccess() else {
        throw CLIError(.permissionDenied, "Screen Recording permission is not granted.")
    }
    guard let widInt = try args.int("window-id"), widInt > 0 else {
        throw CLIError(.usageError, "Required: --window-id WID")
    }
    guard let outDirPath = args.string("out-dir") else {
        throw CLIError(.usageError, "Required: --out-dir DIR")
    }
    let count = (try args.int("count")) ?? (motionOnly ? 120 : 1)
    guard (1...900).contains(count) else {
        throw CLIError(.usageError, "--count must be between 1 and 900")
    }
    let windowId = CGWindowID(widInt)
    _ = NSApplication.shared

    let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
    guard let window = content.windows.first(where: { $0.windowID == windowId }),
          let owner = window.owningApplication else {
        throw CLIError(.runtimeError, "On-screen window \(widInt) not found in SCShareableContent")
    }
    let filter = SCContentFilter(desktopIndependentWindow: window)
    let config = SCStreamConfiguration(preset: .captureHDRStreamCanonicalDisplay)
    config.pixelFormat = kCVPixelFormatType_64RGBAHalf
    config.colorSpaceName = CGColorSpace.extendedLinearSRGB
    config.showsCursor = false
    config.capturesAudio = false
    config.ignoreShadowsSingleWindow = true
    config.queueDepth = 5
    config.minimumFrameInterval = CMTime(value: 1, timescale: 120)
    config.width = max(2, Int((filter.contentRect.width * CGFloat(filter.pointPixelScale)).rounded()))
    config.height = max(2, Int((filter.contentRect.height * CGFloat(filter.pointPixelScale)).rounded()))
    if motionOnly && config.width > 768 {
        config.height = max(2, Int((Double(config.height) * 384.0 / Double(config.width)).rounded()) * 2)
        config.width = 768
    }

    let folder = URL(fileURLWithPath: outDirPath, isDirectory: true)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    let stats = try FileManager.default.attributesOfFileSystem(forPath: folder.path)
    if let free = stats[.systemFreeSize] as? NSNumber {
        let needed = Int64(config.width) * Int64(config.height) * 8 * Int64(count) + 500_000_000
        if free.int64Value < needed {
            throw CLIError(.runtimeError, "Insufficient free scratch space for FP16 capture")
        }
    }

    let screen = NSScreen.screens.first { s in
        guard let num = s.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber else { return false }
        return CGDisplayBounds(num.uint32Value).intersects(window.frame)
    }
    let edr = screen?.maximumExtendedDynamicRangeColorComponentValue ?? 1.0
    let size = CGSize(width: config.width, height: config.height)
    let collector = FP16FrameCollector(outDir: folder, limit: count, owner: owner, windowID: windowId, size: size, edr: edr, motionOnly: motionOnly)
    let stream = SCStream(filter: filter, configuration: config, delegate: collector)
    try stream.addStreamOutput(collector, type: .screen, sampleHandlerQueue: collector.queue)
    try await stream.startCapture()
    let deadline = ProcessInfo.processInfo.systemUptime + 60.0
    while ProcessInfo.processInfo.systemUptime < deadline {
        if collector.queue.sync(execute: { collector.count >= count || collector.failure != nil }) { break }
        try await Task.sleep(nanoseconds: 20_000_000)
    }
    try await stream.stopCapture()
    let (captured, files, err) = collector.queue.sync { (collector.count, collector.savedFiles, collector.failure) }
    if let err = err { throw err }
    if captured != count {
        throw CLIError(.runtimeError, "Incomplete FP16 capture: captured \(captured) of \(count) frames")
    }
    let endContent = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
    let endWin = endContent.windows.first(where: { $0.windowID == windowId && $0.owningApplication?.processID == owner.processID })
    let endEdr = screen?.maximumExtendedDynamicRangeColorComponentValue ?? 1.0
    let stable = (endWin?.frame == window.frame) && (endEdr == edr)
    if !motionOnly && !stable {
        throw CLIError(.runtimeError, "Window geometry or EDR headroom changed during capture; reacquire before color scoring")
    }
    try emitJSON([
        "command": motionOnly ? "capture-burst" : "capture-hdr",
        "timestamp_utc": iso8601UTC(),
        "window_id": widInt,
        "pid": Int(owner.processID),
        "bundle_id": owner.bundleIdentifier,
        "width": config.width,
        "height": config.height,
        "frame_count": captured,
        "edr": Double(edr),
        "hdr": edr > 1.0,
        "motion_only": motionOnly,
        "geometry_and_edr_stable": stable,
        "out_dir": folder.path,
        "files": files
    ])
}

@MainActor
func runHoverDwell(_ args: ParsedArgs) throws {
    try requireAccessibility()
    guard let x = try args.double("x"), let y = try args.double("y") else {
        throw CLIError(.usageError, "Required: --x X --y Y [--duration-ms 1100] [--expect-pid PID]")
    }
    let durationMs = max(100, (try args.int("duration-ms")) ?? 1100)
    let expPid = (try args.int("expect-pid")).map { Int32($0) }
    let front = try verifyExpectedPid(expPid)
    let pt = CGPoint(x: x, y: y)
    guard let moveEvt = CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: pt, mouseButton: .left) else {
        throw CLIError(.runtimeError, "Failed to create CGEvent mouseMoved")
    }
    moveEvt.post(tap: .cghidEventTap)
    usleep(useconds_t(durationMs * 1000))
    try emitJSON([
        "command": "hover-dwell",
        "timestamp_utc": iso8601UTC(),
        "x": x,
        "y": y,
        "duration_ms": durationMs,
        "frontmost": front
    ])
}

@MainActor
func runDisplayModes(_ args: ParsedArgs) throws {
    _ = NSApplication.shared
    var displays: [[String: Any]] = []
    for screen in NSScreen.screens {
        guard let num = screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber else { continue }
        let did = num.uint32Value
        let mode = CGDisplayCopyDisplayMode(did)
        let bounds = CGDisplayBounds(did)
        displays.append([
            "display_id": Int(did),
            "width": mode?.width ?? Int(bounds.width),
            "height": mode?.height ?? Int(bounds.height),
            "pixel_width": mode?.pixelWidth ?? Int(bounds.width * screen.backingScaleFactor),
            "pixel_height": mode?.pixelHeight ?? Int(bounds.height * screen.backingScaleFactor),
            "refresh_rate_hz": mode?.refreshRate ?? 0.0,
            "backing_scale": Double(screen.backingScaleFactor),
            "edr_headroom": Double(screen.maximumExtendedDynamicRangeColorComponentValue),
            "edr_potential_headroom": Double(screen.maximumPotentialExtendedDynamicRangeColorComponentValue)
        ])
    }
    try emitJSON([
        "command": "display-modes",
        "timestamp_utc": iso8601UTC(),
        "display_count": displays.count,
        "displays": displays
    ])
}

func runProbeMedia(_ args: ParsedArgs) async throws {
    guard let filePath = args.string("file") else {
        throw CLIError(.usageError, "Required: --file PATH")
    }
    let url = URL(fileURLWithPath: filePath)
    guard FileManager.default.fileExists(atPath: url.path) else {
        throw CLIError(.runtimeError, "File not found: \(url.path)")
    }
    let ext = url.pathExtension.lowercased()
    let videoExts: Set<String> = ["mov", "mp4", "m4v", "m4a", "avi", "ts", "m2ts"]
    if videoExts.contains(ext) {
        let asset = AVURLAsset(url: url)
        let durTime = (try? await asset.load(.duration)) ?? CMTime.zero
        let durationSec = CMTimeGetSeconds(durTime)
        let gen = AVAssetImageGenerator(asset: asset)
        gen.appliesPreferredTrackTransform = true
        do {
            let img: CGImage
            if #available(macOS 13.0, *) {
                let res = try await gen.image(at: .zero)
                img = res.image
            } else {
                var actualTime = CMTime.zero
                img = try gen.copyCGImage(at: CMTime.zero, actualTime: &actualTime)
            }
            try emitJSON([
                "command": "probe-media",
                "framework": "AVFoundation",
                "file": url.path,
                "decodable": true,
                "width": img.width,
                "height": img.height,
                "bits_per_component": img.bitsPerComponent,
                "duration_s": durationSec.isFinite ? durationSec : 0.0
            ])
        } catch {
            try emitJSON([
                "command": "probe-media",
                "framework": "AVFoundation",
                "file": url.path,
                "decodable": false,
                "duration_s": durationSec.isFinite ? durationSec : 0.0,
                "error": error.localizedDescription
            ])
        }
        return
    }
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil) else {
        try emitJSON([
            "command": "probe-media",
            "framework": "ImageIO",
            "file": url.path,
            "decodable": false,
            "error": "CGImageSourceCreateWithURL returned nil"
        ])
        return
    }
    let uti = (CGImageSourceGetType(src) as String?) ?? ""
    if let img = CGImageSourceCreateImageAtIndex(src, 0, nil) {
        try emitJSON([
            "command": "probe-media",
            "framework": "ImageIO",
            "file": url.path,
            "decodable": true,
            "uti": uti,
            "width": img.width,
            "height": img.height,
            "bits_per_component": img.bitsPerComponent,
            "color_space": (img.colorSpace?.name as String?) ?? ""
        ])
    } else {
        try emitJSON([
            "command": "probe-media",
            "framework": "ImageIO",
            "file": url.path,
            "decodable": false,
            "uti": uti,
            "error": "CGImageSourceCreateImageAtIndex failed to decode frame 0"
        ])
    }
}

// MARK: - Help & Entrypoint

func emitHelp() throws {
    let usage: [String: Any] = [
        "tool": "mac_desktop_cu",
        "subcommands": [
            "preflight [--bundle-id ID] [--app PATH]",
            "windows [--bundle-id PREFIX] [--pid PID] [--on-screen-only]",
            "snapshot --window-id WID --out PNG [--ax-out JSON] [--annotated-out PNG] [--ax-depth 6] [--max-nodes 400]",
            "click --x X --y Y [--double | --right] [--modifiers shift,cmd,opt,ctrl] [--expect-pid PID]",
            "move --x X --y Y [--expect-pid PID]",
            "drag --from X1,Y1 --to X2,Y2 [--duration-ms 300] [--steps 20] [--modifiers ...] [--expect-pid PID]",
            "scroll --x X --y Y --dy N [--dx 0] [--unit pixel|line] [--expect-pid PID]",
            "key --key NAME [--modifiers cmd,shift,opt,ctrl] [--expect-pid PID]",
            "type --text TEXT [--delay-ms 12] [--expect-pid PID]",
            "menu --pid PID [--list | --path \"File > Open...\"]",
            "open-with --app PATH --file PATH [--reveal-finder]",
            "capture-audio --duration-s S --out WAV [--bundle-id PREFIX | --pid PID] [--sample-rate 48000]",
            "watchdog --process-prefix PREFIX [--pid PID] --interval-ms 1000 --warn-rss-gb 10 --stop-rss-gb 14 --stop-swap-gb 8 --out JSONL [--sentinel-out JSON] [--max-seconds 0]",
            "harvest-crashes --since ISO8601 --process-prefix PREFIX [--pids 123,456] [--out JSON]",
            "capture-hdr --window-id WID --out-dir DIR [--count 1]",
            "capture-burst --window-id WID --out-dir DIR [--count 120]",
            "hover-dwell --x X --y Y [--duration-ms 1100] [--expect-pid PID]",
            "display-modes",
            "probe-media --file PATH"
        ],
        "exit_codes": [
            "0": "ok",
            "1": "runtime_error",
            "2": "usage_error",
            "3": "permission_denied",
            "4": "safety_assertion_failed",
            "42": "watchdog_circuit_breaker_triggered"
        ]
    ]
    try emitJSON(usage)
}

@main
struct MacDesktopCU {
    @MainActor
    static func main() async {
        do {
            let args = try parseArgs(CommandLine.arguments)
            if args.bool("help") || args.command == "help" {
                try emitHelp()
                return
            }

            switch args.command {
            case "preflight":
                try runPreflight(args)
            case "windows":
                try runWindows(args)
            case "snapshot":
                if #available(macOS 14.0, *) {
                    try await runSnapshot(args)
                } else {
                    throw CLIError(.runtimeError, "snapshot requires macOS 14.0+")
                }
            case "click":
                try runClick(args)
            case "move":
                try runMove(args)
            case "drag":
                try runDrag(args)
            case "scroll":
                try runScroll(args)
            case "key":
                try runKey(args)
            case "type":
                try runType(args)
            case "menu":
                try runMenu(args)
            case "open-with":
                try await runOpenWith(args)
            case "capture-audio":
                if #available(macOS 13.0, *) {
                    try await runCaptureAudio(args)
                } else {
                    throw CLIError(.runtimeError, "capture-audio requires macOS 13.0+")
                }
            case "watchdog":
                try runWatchdog(args)
            case "harvest-crashes":
                try runHarvestCrashes(args)
            case "capture-hdr":
                if #available(macOS 15.0, *) {
                    try await runCaptureFP16(args, motionOnly: false)
                } else {
                    throw CLIError(.runtimeError, "capture-hdr requires macOS 15.0+")
                }
            case "capture-burst":
                if #available(macOS 15.0, *) {
                    try await runCaptureFP16(args, motionOnly: true)
                } else {
                    throw CLIError(.runtimeError, "capture-burst requires macOS 15.0+")
                }
            case "hover-dwell":
                try runHoverDwell(args)
            case "display-modes":
                try runDisplayModes(args)
            case "probe-media":
                try await runProbeMedia(args)
            default:
                throw CLIError(.usageError, "Unknown subcommand: \(args.command)")
            }
        } catch let cliErr as CLIError {
            emitError(cliErr)
            exit(cliErr.code.rawValue)
        } catch {
            emitError(CLIError(.runtimeError, error.localizedDescription))
            exit(ExitCode.runtimeError.rawValue)
        }
    }
}
