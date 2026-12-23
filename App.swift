import SwiftUI
import Network
import UIKit

func errorText(_ e: UnsafeMutablePointer<IdeviceFfiError>) -> String {
    defer { idevice_error_free(e) }
    return "Rust error \(e.pointee.code)/\(e.pointee.sub_code) (details omitted to protect credentials)"
}
final class Model: ObservableObject {
    @Published var status = "Idle"
    @Published var pin = ""
    @Published var logs = ""
    @Published var busy = false
    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid
    private var started: Date?
    private var heartbeat: Timer?
    private var observers: [NSObjectProtocol] = []
    private var rustPath: URL { root.appendingPathComponent("stages.log") }
    private var configured = false
    func configure() {
        guard !configured else { return }; configured = true
        do { try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true) } catch { log("Diagnostic directory failed"); return }
        let rc = rustPath.path.withCString { idevice_init_logger(0, 4, UnsafeMutablePointer(mutating: $0)) }
        log("Rust stage logger init: \(rc)")
        for (name, label) in [(UIApplication.willResignActiveNotification,"inactive"), (UIApplication.didEnterBackgroundNotification,"background"), (UIApplication.willEnterForegroundNotification,"foreground"), (UIApplication.didBecomeActiveNotification,"active")] {
            observers.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                guard let self = self else { return }; self.log("Lifecycle: \(label); background remaining \(UIApplication.shared.backgroundTimeRemaining) s"); self.collectStages()
            })
        }
    }
    private var seenStages = 0
    func collectStages() {
        guard let data = try? String(contentsOf: rustPath, encoding: .utf8) else { return }
        let lines = data.split(separator: "\n")
        for line in lines.dropFirst(seenStages) {
            // Export only fixed stage identifiers, never arbitrary Rust log text.
            for stage in ["PAIR_STAGE_HANDSHAKE_WAIT", "PAIR_STAGE_HANDSHAKE_REPLY", "PAIR_STAGE_M1_WAIT", "PAIR_STAGE_M2_SEND", "PAIR_STAGE_M3_WAIT", "PAIR_STAGE_M4_SEND", "PAIR_STAGE_M5_WAIT", "PAIR_STAGE_M6_SEND", "PAIR_STAGE_PROOF_FAILED", "PAIR_STAGE_IDENTITY_DECRYPT_FAILED", "PAIR_STAGE_IDENTITY_RECEIVED"] where line.hasSuffix(stage) { log("Rust: " + stage) }
        }
        seenStages = lines.count
    }
    func exportLogs() -> String { collectStages(); return logs }
    private var cancel: OpaquePointer?
    private var browsers: [NWBrowser] = []
    let root = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("Pairing", isDirectory: true)
    func log(_ s: String) { logs += "\(ISO8601DateFormatter().string(from: Date())) \(s)\n" }
    func inspect() {
        let record = root.appendingPathComponent("current/record.plist")
        guard FileManager.default.fileExists(atPath: record.path) else { log("No saved record"); return }
        var handle: OpaquePointer?
        if let e = record.path.withCString({ rp_pairing_file_read($0, &handle) }) { log(errorText(e)); return }
        rp_pairing_file_free(handle)
        let irk = try? Data(contentsOf: root.appendingPathComponent("current/host.irk"))
        status = irk?.count == 16 ? "Saved pairing readable" : "Host identity missing"
        log(status)
    }
    func discover() {
        for b in browsers { b.cancel() }; browsers.removeAll()
        for type in ["_remotepairing._tcp", "_remotepairing-pairable-host._tcp", "_remoted._tcp"] {
            let b = NWBrowser(for: .bonjour(type: type, domain: "local."), using: .tcp)
            b.stateUpdateHandler = { [weak self] state in DispatchQueue.main.async { self?.log("Browse \(type): \(state)") } }
            b.browseResultsChangedHandler = { [weak self] results, _ in DispatchQueue.main.async { self?.log("Browse \(type): \(results.count) results") } }
            browsers.append(b); b.start(queue: .global())
        }
    }
    func start() {
        guard !busy, let token = pairable_host_cancel_new() else { return }
        configure()
        started = Date()
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "Developer pairing") { [weak self] in
            guard let self = self else { return }; self.log("Background task expired"); self.stop(); self.endBackground()
        }
        log("Background task acquired: \(backgroundTask != .invalid)")
        heartbeat = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            guard let self = self else { return }; self.collectStages()
        }
        cancel = token; busy = true; pin = ""; status = "Waiting for device"; log("Starting PIN-required responder, automatic port")
        let context = Unmanaged.passRetained(self).toOpaque()
        let root = self.root
        DispatchQueue.global(qos: .userInitiated).async {
            var record: OpaquePointer?
            var irk = [UInt8](repeating: 0, count: 16)
            let err = irk.withUnsafeMutableBufferPointer { bytes in
                "Pairing Test".withCString { name in
                    pairable_host_accept(name, nil, 0, { p, ctx in
                        guard let p = p, let ctx = ctx else { return }
                        let code = String(cString: p)
                        let model = Unmanaged<Model>.fromOpaque(ctx).takeUnretainedValue()
                        DispatchQueue.main.async { model.pin = code; model.status = "Enter PIN on device"; model.log("PIN callback received (not logged)") }
                    }, context, token, bytes.baseAddress, nil, &record)
                }
            }
            var result = "Pairing failed"
            if let err = err { result = errorText(err) }
            else if let record = record {
                defer { rp_pairing_file_free(record) }
                let fm = FileManager.default
                let stage = root.appendingPathComponent(UUID().uuidString)
                do {
                    try fm.createDirectory(at: stage, withIntermediateDirectories: true)
                    defer { try? fm.removeItem(at: stage) }
                    let path = stage.appendingPathComponent("record.plist").path
                    if let e = path.withCString({ rp_pairing_file_write(record, $0) }) { throw NSError(domain: errorText(e), code: 1) }
                    try fm.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication, .posixPermissions: 0o600], ofItemAtPath: path)
                    try Data(irk).write(to: stage.appendingPathComponent("host.irk"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                    var protected = stage; var values = URLResourceValues(); values.isExcludedFromBackup = true; try protected.setResourceValues(values)
                    let dest = root.appendingPathComponent("current")
                    if fm.fileExists(atPath: dest.path) { _ = try fm.replaceItemAt(dest, withItemAt: stage) } else { try fm.moveItem(at: stage, to: dest) }
                    result = "Pairing succeeded; record saved"
                } catch { result = "Pairing succeeded but storage failed: \(error.localizedDescription)" }
            }
            DispatchQueue.main.async {
                self.collectStages(); self.heartbeat?.invalidate(); self.heartbeat = nil; self.endBackground()
                if let started = self.started { self.log("Pairing elapsed: \(Int(Date().timeIntervalSince(started))) s") }
                self.cancel = nil; pairable_host_cancel_free(token); self.busy = false; self.pin = ""; self.status = result; self.log(result)
                Unmanaged<Model>.fromOpaque(context).release()
            }
        }
    }
    func endBackground() {
        if backgroundTask != .invalid { UIApplication.shared.endBackgroundTask(backgroundTask); backgroundTask = .invalid }
    }
    func stop() { if let c = cancel { pairable_host_cancel_signal(c); status = "Cancelling"; log("Cancellation requested") } }
}
@main struct PairingApp: App {
    @StateObject var model = Model()
    var body: some Scene { WindowGroup { NavigationStack { Form {
        Section("Status") { Text(model.status); if !model.pin.isEmpty { Text(model.pin).font(.largeTitle.monospacedDigit()) }; Text("Pairing only. No developer tunnel.").font(.caption) }
        Section("Pairing") { Button("Start pairing") { model.start() }.disabled(model.busy); Button("Cancel") { model.stop() }.disabled(!model.busy); Button("Check saved record") { model.inspect() }.disabled(model.busy); Button("Discover Bonjour services") { model.discover() } }
        Section("Diagnostics") { ShareLink(item: model.logs); Button("Copy logs") { UIPasteboard.general.string = model.exportLogs() }; Text(model.logs).font(.caption.monospaced()).textSelection(.enabled) }
    }.navigationTitle("Pairing Test") }.onAppear { model.configure(); model.inspect() } } }
}
