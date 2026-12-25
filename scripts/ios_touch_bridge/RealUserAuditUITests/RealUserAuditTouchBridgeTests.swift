import Foundation
import UIKit
import XCTest

/// Zero-target-code-modification XCUITest Touch Bridge for Cross-Platform Real-User Audit.
///
/// Communicates exclusively with `ios_cu.py` over loopback `127.0.0.1` using a per-session
/// bearer token (`RUA_BRIDGE_URL`, `RUA_BRIDGE_TOKEN`). Drives ANY installed iOS/iPadOS
/// Simulator app via real touch gestures while exposing fast single-IPC accessibility
/// snapshots (`app.snapshot()`) for tree diffing, `<44pt` HIG auditing, keyboard occlusion
/// checks, and SpringBoard/Share-Sheet detection.
final class RealUserAuditTouchBridgeTests: XCTestCase {

    private var activeBundleId: String = "com.apple.mobilesafari"
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
    private let minTouchTargetPt: Double = 44.0

    override func setUpWithError() throws {
        continueAfterFailure = true
    }

    func testRealUserAuditTouchBridge() throws {
        let env = ProcessInfo.processInfo.environment
        guard let baseURLString = env["RUA_BRIDGE_URL"], !baseURLString.isEmpty,
              let baseURL = URL(string: baseURLString) else {
            XCTContext.runActivity(named: "No RUA_BRIDGE_URL set; idle compile check passed") { _ in }
            return
        }
        let token = env["RUA_BRIDGE_TOKEN"] ?? ""
        if let initialBundle = env["RUA_TARGET_BUNDLE_ID"], !initialBundle.isEmpty {
            activeBundleId = initialBundle
        }

        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 35
        cfg.timeoutIntervalForResource = 60
        let session = URLSession(configuration: cfg)

        let pollURL = baseURL.appendingPathComponent("poll")
        let resultURL = baseURL.appendingPathComponent("result")
        var consecutiveErrors = 0

        while true {
            var req = URLRequest(url: pollURL)
            req.httpMethod = "GET"
            req.setValue(token, forHTTPHeaderField: "X-RUA-Token")

            let (statusCode, data, err) = syncRequest(session: session, request: req)
            if err != nil {
                consecutiveErrors += 1
                if consecutiveErrors >= 6 { break }
                Thread.sleep(forTimeInterval: 0.4)
                continue
            }
            consecutiveErrors = 0

            if statusCode == 204 || data == nil || data!.isEmpty {
                continue
            }
            if statusCode == 410 {
                break
            }
            guard statusCode == 200,
                  let rawData = data,
                  let cmd = try? JSONSerialization.jsonObject(with: rawData) as? [String: Any],
                  let cmdId = cmd["id"] as? String,
                  let action = cmd["action"] as? String else {
                Thread.sleep(forTimeInterval: 0.15)
                continue
            }

            let params = (cmd["params"] as? [String: Any]) ?? [:]
            if let bid = params["bundleId"] as? String, !bid.isEmpty {
                activeBundleId = bid
            }

            if action == "shutdown" {
                postResult(session: session, url: resultURL, token: token, payload: [
                    "id": cmdId,
                    "ok": true,
                    "result": ["status": "shutting_down"],
                    "latencyMs": 0,
                ])
                break
            }

            let t0 = CFAbsoluteTimeGetCurrent()
            let responsePayload: [String: Any]
            do {
                let res = try executeCommand(action: action, params: params)
                let elapsedMs = Int(((CFAbsoluteTimeGetCurrent() - t0) * 1000.0).rounded())
                responsePayload = [
                    "id": cmdId,
                    "ok": true,
                    "result": res,
                    "latencyMs": elapsedMs,
                ]
            } catch {
                let elapsedMs = Int(((CFAbsoluteTimeGetCurrent() - t0) * 1000.0).rounded())
                responsePayload = [
                    "id": cmdId,
                    "ok": false,
                    "error": error.localizedDescription,
                    "latencyMs": elapsedMs,
                ]
            }
            postResult(session: session, url: resultURL, token: token, payload: responsePayload)
        }
    }

    // MARK: - Sync Loopback HTTP Helpers

    private func syncRequest(session: URLSession, request: URLRequest) -> (Int, Data?, Error?) {
        let sem = DispatchSemaphore(value: 0)
        var status = 0
        var outData: Data?
        var outErr: Error?
        let task = session.dataTask(with: request) { data, response, error in
            if let http = response as? HTTPURLResponse { status = http.statusCode }
            outData = data
            outErr = error
            sem.signal()
        }
        task.resume()
        _ = sem.wait(timeout: .now() + 40.0)
        return (status, outData, outErr)
    }

    private func postResult(session: URLSession, url: URL, token: String, payload: [String: Any]) {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(token, forHTTPHeaderField: "X-RUA-Token")
        req.httpBody = try? JSONSerialization.data(withJSONObject: payload, options: [])
        _ = syncRequest(session: session, request: req)
    }

    // MARK: - Command Dispatch

    private func targetApp(_ params: [String: Any]) -> XCUIApplication {
        let bid = (params["bundleId"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolved = (bid != nil && !bid!.isEmpty) ? bid! : activeBundleId
        return XCUIApplication(bundleIdentifier: resolved)
    }

    private func numberParam(_ params: [String: Any], _ key: String) -> Double? {
        if let d = params[key] as? Double { return d }
        if let i = params[key] as? Int { return Double(i) }
        if let n = params[key] as? NSNumber { return n.doubleValue }
        return nil
    }

    private func screenFrame(for app: XCUIApplication) -> CGRect {
        let bounds = UIScreen.main.bounds
        if bounds.width > 10 && bounds.height > 10 { return bounds }
        if app.state == .runningForeground && app.frame.width > 10 && app.frame.height > 10 { return app.frame }
        return CGRect(x: 0, y: 0, width: 393, height: 852)
    }

    private func resolvePoint(params: [String: Any], app: XCUIApplication, xKey: String = "x", yKey: String = "y") -> CGPoint? {
        guard let rawX = numberParam(params, xKey), let rawY = numberParam(params, yKey) else { return nil }
        let frame = screenFrame(for: app)
        let normalized = (params["normalized"] as? Bool) ?? (rawX >= 0.0 && rawX <= 1.0 && rawY >= 0.0 && rawY <= 1.0)
        if normalized {
            return CGPoint(x: frame.minX + rawX * frame.width, y: frame.minY + rawY * frame.height)
        }
        return CGPoint(x: rawX, y: rawY)
    }

    private func executeCommand(action: String, params: [String: Any]) throws -> [String: Any] {
        let app = targetApp(params)
        switch action {
        case "ping":
            let frame = screenFrame(for: app)
            let kbVisible = app.state == .runningForeground ? (app.keyboards.count > 0) : false
            return [
                "status": "ready",
                "bundleId": activeBundleId,
                "appState": appStateName(app.state),
                "screen": ["widthPt": round1(frame.width), "heightPt": round1(frame.height), "scale": round1(UIScreen.main.scale)],
                "orientation": orientationName(XCUIDevice.shared.orientation),
                "keyboardVisible": kbVisible,
            ]
        case "launch_app":
            app.launch()
            return ["status": "launched", "bundleId": activeBundleId, "appState": appStateName(app.state)]
        case "activate_app":
            app.activate()
            return ["status": "activated", "bundleId": activeBundleId, "appState": appStateName(app.state)]
        case "terminate_app":
            app.terminate()
            return ["status": "terminated", "bundleId": activeBundleId, "appState": appStateName(app.state)]
        case "snapshot_ax":
            let maxNodes = (params["maxNodes"] as? Int) ?? 250
            let minPt = numberParam(params, "minTouchTargetPt") ?? minTouchTargetPt
            return buildSnapshotSummary(for: app, maxNodes: maxNodes, minTargetPt: minPt)
        case "tap":
            return try performTap(app: app, params: params, mode: "tap")
        case "double_tap":
            return try performTap(app: app, params: params, mode: "double_tap")
        case "long_press":
            return try performTap(app: app, params: params, mode: "long_press")
        case "rapid_tap":
            return try performRapidTap(app: app, params: params)
        case "swipe":
            return try performSwipe(app: app, params: params)
        case "adjust_slider":
            return try performAdjustSlider(app: app, params: params)
        case "pinch":
            let scale = numberParam(params, "scale") ?? 1.6
            let velocity = numberParam(params, "velocity") ?? (scale >= 1.0 ? 1.5 : -1.5)
            let target: XCUIElement = {
                if let el = findElement(in: app, label: params["label"] as? String, identifier: params["identifier"] as? String, index: (params["index"] as? Int) ?? 0) {
                    return el
                }
                return app.windows.firstMatch.exists ? app.windows.firstMatch : app
            }()
            target.pinch(withScale: CGFloat(scale), velocity: CGFloat(velocity))
            return ["status": "pinched", "scale": scale, "velocity": velocity]
        case "rotate_gesture":
            let rotation = numberParam(params, "rotation") ?? 0.785
            let velocity = numberParam(params, "velocity") ?? 1.0
            let target = app.windows.firstMatch.exists ? app.windows.firstMatch : app
            target.rotate(CGFloat(rotation), withVelocity: CGFloat(velocity))
            return ["status": "rotated_gesture", "rotationRad": rotation, "velocity": velocity]
        case "type_text":
            return try performTypeText(app: app, params: params)
        case "press_key":
            return performPressKey(app: app, params: params)
        case "set_orientation":
            let target = ((params["orientation"] as? String) ?? "portrait").lowercased()
            switch target {
            case "landscape", "landscapeleft", "landscape-left":
                XCUIDevice.shared.orientation = .landscapeLeft
            case "landscaperight", "landscape-right":
                XCUIDevice.shared.orientation = .landscapeRight
            case "portraitupsidedown", "upside-down":
                XCUIDevice.shared.orientation = .portraitUpsideDown
            default:
                XCUIDevice.shared.orientation = .portrait
            }
            Thread.sleep(forTimeInterval: 0.35)
            let frame = screenFrame(for: app)
            return [
                "status": "orientation_updated",
                "orientation": orientationName(XCUIDevice.shared.orientation),
                "screen": ["widthPt": round1(frame.width), "heightPt": round1(frame.height)],
            ]
        default:
            throw NSError(domain: "RealUserAuditTouchBridge", code: 400, userInfo: [NSLocalizedDescriptionKey: "Unsupported action: \(action)"])
        }
    }

    // MARK: - Touch Actions

    private func performTap(app: XCUIApplication, params: [String: Any], mode: String) throws -> [String: Any] {
        let duration = numberParam(params, "duration") ?? 0.8
        let label = (params["label"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let identifier = (params["identifier"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let index = (params["index"] as? Int) ?? 0

        if let pt = resolvePoint(params: params, app: app) {
            let coord = app.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0)).withOffset(CGVector(dx: pt.x, dy: pt.y))
            switch mode {
            case "double_tap": coord.doubleTap()
            case "long_press": coord.press(forDuration: duration)
            default: coord.tap()
            }
            return ["status": mode, "mode": "coordinate", "point": ["x": round1(pt.x), "y": round1(pt.y)]]
        }

        let el = findElement(in: app, label: label, identifier: identifier, index: index)
            ?? findElement(in: springboard, label: label, identifier: identifier, index: index)
        guard let target = el, target.exists else {
            return ["status": "not_found", "mode": "label", "requestedLabel": label ?? "", "requestedIdentifier": identifier ?? ""]
        }

        let f = target.frame
        if target.isHittable {
            switch mode {
            case "double_tap": target.doubleTap()
            case "long_press": target.press(forDuration: duration)
            default: target.tap()
            }
        } else {
            let coord = app.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0)).withOffset(CGVector(dx: f.midX, dy: f.midY))
            switch mode {
            case "double_tap": coord.doubleTap()
            case "long_press": coord.press(forDuration: duration)
            default: coord.tap()
            }
        }
        return [
            "status": mode,
            "mode": "label",
            "matchedLabel": target.label,
            "matchedIdentifier": target.identifier,
            "wasHittable": target.isHittable,
            "under44pt": (f.width > 0 && f.width < 44.0) || (f.height > 0 && f.height < 44.0),
            "frame": frameDict(f),
        ]
    }

    private func performRapidTap(app: XCUIApplication, params: [String: Any]) throws -> [String: Any] {
        let count = max(2, min(6, (params["count"] as? Int) ?? 3))
        let intervalMs = max(30.0, min(400.0, numberParam(params, "intervalMs") ?? 90.0))
        var pt = resolvePoint(params: params, app: app)
        if pt == nil {
            if let el = findElement(in: app, label: params["label"] as? String, identifier: params["identifier"] as? String, index: (params["index"] as? Int) ?? 0), el.exists {
                pt = CGPoint(x: el.frame.midX, y: el.frame.midY)
            }
        }
        guard let tapPt = pt else {
            return ["status": "not_found", "mode": "rapid_tap", "count": count]
        }
        let coord = app.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0)).withOffset(CGVector(dx: tapPt.x, dy: tapPt.y))
        for i in 0..<count {
            coord.tap()
            if i + 1 < count { Thread.sleep(forTimeInterval: intervalMs / 1000.0) }
        }
        return ["status": "rapid_tap", "count": count, "intervalMs": intervalMs, "point": ["x": round1(tapPt.x), "y": round1(tapPt.y)]]
    }

    private func performSwipe(app: XCUIApplication, params: [String: Any]) throws -> [String: Any] {
        let frame = screenFrame(for: app)
        let holdDuration = numberParam(params, "holdDuration") ?? 0.05
        let startPt: CGPoint
        let endPt: CGPoint
        if let p1 = resolvePoint(params: params, app: app, xKey: "fromX", yKey: "fromY"),
           let p2 = resolvePoint(params: params, app: app, xKey: "toX", yKey: "toY") {
            startPt = p1
            endPt = p2
        } else {
            let dir = ((params["direction"] as? String) ?? "up").lowercased()
            let cx = frame.midX
            let cy = frame.midY
            switch dir {
            case "down":
                startPt = CGPoint(x: cx, y: frame.minY + frame.height * 0.28)
                endPt = CGPoint(x: cx, y: frame.minY + frame.height * 0.78)
            case "left":
                startPt = CGPoint(x: frame.minX + frame.width * 0.82, y: cy)
                endPt = CGPoint(x: frame.minX + frame.width * 0.18, y: cy)
            case "right":
                startPt = CGPoint(x: frame.minX + frame.width * 0.18, y: cy)
                endPt = CGPoint(x: frame.minX + frame.width * 0.82, y: cy)
            case "edge-back", "back":
                startPt = CGPoint(x: frame.minX + max(4.0, frame.width * 0.02), y: cy)
                endPt = CGPoint(x: frame.minX + frame.width * 0.78, y: cy)
            case "pull-to-refresh", "refresh":
                startPt = CGPoint(x: cx, y: frame.minY + frame.height * 0.22)
                endPt = CGPoint(x: cx, y: frame.minY + frame.height * 0.75)
            default:
                startPt = CGPoint(x: cx, y: frame.minY + frame.height * 0.74)
                endPt = CGPoint(x: cx, y: frame.minY + frame.height * 0.24)
            }
        }
        let origin = app.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
        origin.withOffset(CGVector(dx: startPt.x, dy: startPt.y))
            .press(forDuration: holdDuration, thenDragTo: origin.withOffset(CGVector(dx: endPt.x, dy: endPt.y)))
        return [
            "status": "swiped",
            "from": ["x": round1(startPt.x), "y": round1(startPt.y)],
            "to": ["x": round1(endPt.x), "y": round1(endPt.y)],
        ]
    }

    private func performAdjustSlider(app: XCUIApplication, params: [String: Any]) throws -> [String: Any] {
        let pos = max(0.0, min(1.0, numberParam(params, "position") ?? 0.5))
        guard let el = findElement(in: app, label: params["label"] as? String, identifier: params["identifier"] as? String, index: (params["index"] as? Int) ?? 0), el.exists else {
            return ["status": "not_found", "mode": "adjust_slider"]
        }
        el.adjust(toNormalizedSliderPosition: CGFloat(pos))
        return ["status": "adjusted", "position": pos, "value": (el.value as? String) ?? ""]
    }

    private func performTypeText(app: XCUIApplication, params: [String: Any]) throws -> [String: Any] {
        guard let text = params["text"] as? String else {
            throw NSError(domain: "RealUserAuditTouchBridge", code: 400, userInfo: [NSLocalizedDescriptionKey: "type_text requires 'text'"])
        }
        let clearFirst = (params["clearFirst"] as? Bool) ?? false
        let submit = (params["submit"] as? Bool) ?? false
        var targetEl: XCUIElement?
        if let pt = resolvePoint(params: params, app: app) {
            app.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0)).withOffset(CGVector(dx: pt.x, dy: pt.y)).tap()
            Thread.sleep(forTimeInterval: 0.25)
        } else {
            targetEl = findElement(in: app, label: params["label"] as? String, identifier: params["identifier"] as? String, index: (params["index"] as? Int) ?? 0)
            if let el = targetEl, el.exists {
                el.tap()
                Thread.sleep(forTimeInterval: 0.25)
            }
        }
        if clearFirst {
            let count = min(((targetEl?.value as? String)?.count ?? 20) + 4, 80)
            let del = String(repeating: XCUIKeyboardKey.delete.rawValue, count: count)
            if let el = targetEl, el.exists { el.typeText(del) } else { app.typeText(del) }
        }
        let payload = submit ? "\(text)\n" : text
        if let el = targetEl, el.exists { el.typeText(payload) } else { app.typeText(payload) }
        return ["status": "typed", "charCount": text.count, "submitted": submit, "keyboardVisible": app.keyboards.count > 0]
    }

    private func performPressKey(app: XCUIApplication, params: [String: Any]) -> [String: Any] {
        let key = ((params["key"] as? String) ?? "return").lowercased()
        switch key {
        case "home": XCUIDevice.shared.press(.home)
        case "delete", "backspace": app.typeText(XCUIKeyboardKey.delete.rawValue)
        case "escape", "esc": app.typeText(XCUIKeyboardKey.escape.rawValue)
        case "tab": app.typeText(XCUIKeyboardKey.tab.rawValue)
        case "space": app.typeText(" ")
        default: app.typeText("\n")
        }
        return ["status": "key_pressed", "key": key]
    }

    // MARK: - Snapshot & Element Search

    private func findElement(in root: XCUIApplication, label: String?, identifier: String?, index: Int) -> XCUIElement? {
        if let id = identifier, !id.isEmpty {
            let q = root.descendants(matching: .any).matching(identifier: id)
            if q.count > index { return q.element(boundBy: index) }
            if q.firstMatch.exists { return q.firstMatch }
        }
        if let lbl = label, !lbl.isEmpty {
            let exact = root.descendants(matching: .any).matching(NSPredicate(format: "label ==[c] %@ OR title ==[c] %@", lbl, lbl))
            if exact.count > index { return exact.element(boundBy: index) }
            if exact.firstMatch.exists { return exact.firstMatch }
            let partial = root.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS[cd] %@ OR title CONTAINS[cd] %@", lbl, lbl))
            if partial.count > index { return partial.element(boundBy: index) }
            if partial.firstMatch.exists { return partial.firstMatch }
        }
        return nil
    }

    private func buildSnapshotSummary(for app: XCUIApplication, maxNodes: Int, minTargetPt: Double) -> [String: Any] {
        let frame = screenFrame(for: app)
        let kbVisible = app.state == .runningForeground && app.keyboards.count > 0 && app.keyboards.firstMatch.frame.height > 20
        let kbFrame: CGRect? = kbVisible ? app.keyboards.firstMatch.frame : nil
        var elements: [[String: Any]] = []
        var smallTargets: [[String: Any]] = []
        var kbOccluded: [[String: Any]] = []
        var alerts: [[String: Any]] = []

        if let rootSnap = try? app.snapshot() {
            collectNodes(
                from: rootSnap,
                screenBounds: frame,
                keyboardFrame: kbFrame,
                maxNodes: maxNodes,
                minTargetPt: minTargetPt,
                elements: &elements,
                smallTargets: &smallTargets,
                kbOccluded: &kbOccluded,
                alerts: &alerts
            )
        }
        if springboard.alerts.count > 0, let sbSnap = try? springboard.snapshot() {
            collectAlerts(from: sbSnap, alerts: &alerts)
        }
        return [
            "bundleId": activeBundleId,
            "appState": appStateName(app.state),
            "orientation": orientationName(XCUIDevice.shared.orientation),
            "screen": ["widthPt": round1(frame.width), "heightPt": round1(frame.height), "scale": round1(UIScreen.main.scale)],
            "keyboardVisible": kbVisible,
            "keyboardFrame": kbFrame != nil ? frameDict(kbFrame!) : NSNull(),
            "elementCount": elements.count,
            "elements": elements,
            "smallTouchTargetsUnder44pt": smallTargets,
            "keyboardOccludedControls": kbOccluded,
            "activeAlertsAndSheets": alerts,
        ]
    }

    private func collectNodes(
        from node: XCUIElementSnapshot,
        screenBounds: CGRect,
        keyboardFrame: CGRect?,
        maxNodes: Int,
        minTargetPt: Double,
        elements: inout [[String: Any]],
        smallTargets: inout [[String: Any]],
        kbOccluded: inout [[String: Any]],
        alerts: inout [[String: Any]]
    ) {
        if elements.count >= maxNodes { return }
        let type = node.elementType
        let f = node.frame
        let lbl = node.label.trimmingCharacters(in: .whitespacesAndNewlines)
        let ttl = node.title.trimmingCharacters(in: .whitespacesAndNewlines)
        let id = node.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let val = (node.value as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        if type == .alert || type == .sheet || type == .dialog {
            alerts.append(["type": elementTypeName(type), "label": lbl, "title": ttl, "frame": frameDict(f)])
        }
        let interactive = isInteractiveType(type)
        let visible = f.width > 1 && f.height > 1 && f.intersects(screenBounds)
        let meaningful = visible && (interactive || !lbl.isEmpty || !ttl.isEmpty || !val.isEmpty)

        if meaningful && type != .window && type != .application && type != .other {
            let underMin = interactive && (f.width < minTargetPt || f.height < minTargetPt)
            let entry: [String: Any] = [
                "id": elements.count + 1,
                "type": elementTypeName(type),
                "role": elementTypeName(type),
                "label": lbl,
                "title": ttl,
                "identifier": id,
                "value": String(val.prefix(120)),
                "enabled": node.isEnabled,
                "selected": node.isSelected,
                "interactive": interactive,
                "under44pt": underMin,
                "frame": frameDict(f),
            ]
            elements.append(entry)
            if underMin {
                smallTargets.append(["label": lbl, "identifier": id, "type": elementTypeName(type), "frame": frameDict(f)])
            }
            if let kbf = keyboardFrame, interactive && type != .key && type != .keyboard && f.intersects(kbf) {
                kbOccluded.append(["label": lbl, "identifier": id, "type": elementTypeName(type), "frame": frameDict(f)])
            }
        }
        for child in node.children {
            if elements.count >= maxNodes { break }
            collectNodes(from: child, screenBounds: screenBounds, keyboardFrame: keyboardFrame, maxNodes: maxNodes, minTargetPt: minTargetPt, elements: &elements, smallTargets: &smallTargets, kbOccluded: &kbOccluded, alerts: &alerts)
        }
    }

    private func collectAlerts(from node: XCUIElementSnapshot, alerts: inout [[String: Any]]) {
        if node.elementType == .alert || node.elementType == .sheet {
            alerts.append(["type": elementTypeName(node.elementType), "label": node.label, "title": node.title, "frame": frameDict(node.frame)])
        }
        for child in node.children { collectAlerts(from: child, alerts: &alerts) }
    }

    private func isInteractiveType(_ t: XCUIElement.ElementType) -> Bool {
        switch t {
        case .button, .switch, .toggle, .checkBox, .radioButton, .slider, .stepper, .textField, .secureTextField, .searchField, .textView, .link, .tab, .segmentedControl, .picker, .pickerWheel, .datePicker, .cell, .menuItem:
            return true
        default:
            return false
        }
    }

    private func elementTypeName(_ t: XCUIElement.ElementType) -> String {
        switch t {
        case .button: return "button"
        case .staticText: return "text"
        case .textField, .secureTextField, .textView: return "input"
        case .searchField: return "search"
        case .switch, .toggle, .checkBox, .radioButton: return "toggle"
        case .slider: return "slider"
        case .stepper: return "stepper"
        case .tab: return "tab"
        case .segmentedControl: return "segmented"
        case .picker, .pickerWheel, .datePicker: return "picker"
        case .link: return "link"
        case .cell: return "list-item"
        case .alert: return "alert"
        case .sheet: return "sheet"
        case .dialog: return "dialog"
        case .navigationBar: return "navigation"
        case .tabBar: return "tabbar"
        case .image: return "image"
        default: return "group"
        }
    }

    private func appStateName(_ s: XCUIApplication.State) -> String {
        switch s {
        case .notRunning: return "notRunning"
        case .runningBackgroundSuspended: return "backgroundSuspended"
        case .runningBackground: return "background"
        case .runningForeground: return "foreground"
        default: return "unknown"
        }
    }

    private func orientationName(_ o: UIDeviceOrientation) -> String {
        switch o {
        case .portrait: return "portrait"
        case .portraitUpsideDown: return "portraitUpsideDown"
        case .landscapeLeft: return "landscapeLeft"
        case .landscapeRight: return "landscapeRight"
        default: return "unknown"
        }
    }

    private func round1(_ v: CGFloat) -> Double { (Double(v) * 10.0).rounded() / 10.0 }
    private func frameDict(_ r: CGRect) -> [String: Any] {
        ["x": round1(r.origin.x), "y": round1(r.origin.y), "w": round1(r.size.width), "h": round1(r.size.height)]
    }
}
