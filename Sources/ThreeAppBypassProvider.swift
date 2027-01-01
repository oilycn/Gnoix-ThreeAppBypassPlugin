//
//  ThreeAppBypassProvider.swift
//  ThreeAppBypassPlugin
//
//  无界面 3 App 突破后台提供者：
//  - 不注册 UI 模块，不主动显示任何页面
//  - 宿主在免费 Apple ID 安装被 3 应用上限拦截时自动调用 executeBypass()
//  - 只包含 lara-f2 最小链路：签名 profile 验签 → 数据型内核读写 → 沙盒逃逸 → 移除 xattr
//  - 失败时 fail-closed，不执行未验签 profile 或未确认的内核写入
//

import Foundation
import CryptoKit
import Darwin
import UIKit
import GnoixPluginKit

// MARK: - Ed25519 verifier required by lara's offsets_profile.m

@_cdecl("lara_swift_ed25519_verify")
public func lara_swift_ed25519_verify(_ pub: UnsafePointer<UInt8>,
                                      _ msg: UnsafePointer<UInt8>,
                                      _ msgLen: Int,
                                      _ sig: UnsafePointer<UInt8>,
                                      _ sigLen: Int) -> Bool {
    guard sigLen == 64, msgLen >= 0 else { return false }
    let keyData = Data(bytes: pub, count: 32)
    guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: keyData) else { return false }
    let signature = Data(bytes: sig, count: sigLen)
    let message = msgLen > 0 ? Data(bytes: msg, count: msgLen) : Data()
    return key.isValidSignature(signature, for: message)
}

// MARK: - Logging sink / C callbacks

private final class ThreeAppBypassLogSink: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [String] = []

    func append(_ raw: String) {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        lock.lock()
        lines.append(text)
        if lines.count > 200 {
            lines.removeFirst(lines.count - 200)
        }
        lock.unlock()
        NSLog("[ThreeAppBypass] %@", text)
    }

    func snapshot(maxLines: Int = 6) -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return Array(lines.suffix(max(0, maxLines)))
    }
}

private let threeAppLogSink = ThreeAppBypassLogSink()

private func threeAppNativeLogTrampoline(_ msg: UnsafePointer<CChar>?) {
    guard let msg else { return }
    threeAppLogSink.append("[krw] \(String(cString: msg))")
}

private func threeAppDSLogTrampoline(_ msg: UnsafePointer<CChar>?) {
    guard let msg else { return }
    threeAppLogSink.append(String(cString: msg))
}

private func threeAppDSStatusTrampoline(_ msg: UnsafePointer<CChar>?) {
    guard let msg else { return }
    threeAppLogSink.append(String(cString: msg))
}

private func threeAppDSProgressTrampoline(_ progress: Double) {
    // 无界面插件不维护进度条；HUD/状态由宿主安装控制台展示
    _ = progress
}

private func threeAppSBXLogTrampoline(_ msg: UnsafePointer<CChar>?) {
    guard let msg else { return }
    threeAppLogSink.append("[sbx] \(String(cString: msg))")
}

private let installThreeAppCallbacks: Void = {
    lara_set_native_log_callback(threeAppNativeLogTrampoline)
    ds_set_log_callback(threeAppDSLogTrampoline)
    ds_set_status_callback(threeAppDSStatusTrampoline)
    ds_set_progress_callback(threeAppDSProgressTrampoline)
    sbx_setlogcallback(threeAppSBXLogTrampoline)
}()

// MARK: - Errors

private enum ThreeAppBypassError: LocalizedError, Equatable {
    case alreadyRunning
    case unsupportedDevice(String)
    case profileUnavailable(String)
    case profileFetchFailed(String)
    case exploitFailed(Int32)
    case sandboxEscapeFailed(Int32)
    case cancelled

    var errorDescription: String? {
        switch self {
        case .alreadyRunning:
            return "3 App 突破正在执行中，请稍候"
        case .unsupportedDevice(let detail):
            return "当前设备/系统不支持 3 App 突破：\(detail)"
        case .profileUnavailable(let detail):
            return "签名 Profile 不可用：\(detail)"
        case .profileFetchFailed(let detail):
            return "获取签名 Profile 失败：\(detail)"
        case .exploitFailed(let code):
            return "内核读写初始化失败（代码 \(code)）"
        case .sandboxEscapeFailed(let code):
            return "沙盒逃逸失败（代码 \(code)）"
        case .cancelled:
            return "3 App 突破已取消"
        }
    }
}

// MARK: - Provider

public final class ThreeAppBypassProvider: NSObject, GnoixThreeAppBypassProviding {
    private static let xattrKey = "com.apple.installd.validatedByFreeProfile"
    private static let primaryProfileBase = "https://lara-f2-profiles.pages.dev/v1"
    private static let fallbackProfileBase = "https://lara-f2.pages.dev/v1"
    private static let overrideProfileBaseDefaultsKey = "GnoixThreeAppProfileBaseURL"
    private static let metadataRecordKey = "GnoixThreeAppBypass.bundleMetadata.v1"

    private let stateLock = NSLock()
    private let workQueue = DispatchQueue(label: "cn.oily.gnoix.threeappbypass.work", qos: .userInitiated)

    private let machine: String
    private let build: String
    private let kernelUUID: String

    private var isRunning = false
    private var cancelRequested = false
    private var profileReady = false
    private var profileMessage = "尚未检查"
    private var sessionExploited = false
    private var lastResultMessage: String?
    private var backgroundObserver: NSObjectProtocol?

    public override init() {
        _ = installThreeAppCallbacks
        machine = String(cString: lara_profile_current_machine())
        build = String(cString: lara_profile_current_build())
        kernelUUID = String(cString: lara_profile_current_kernel_uuid())
        super.init()
        // 无界面也需要感知宿主进入后台：及时取消正在执行的内核任务，避免进程挂起时 carrier 仍活跃。
        backgroundObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            guard let self else { return }
            let running = self.status().isRunning
            if running {
                threeAppLogSink.append("[lifecycle] 宿主进入后台，已请求取消当前内核任务")
                self.cancelCurrentRun()
            }
            self.cleanupExploitSession(reason: "host-background")
        }
        // 后台检查本地缓存 Profile；不阻塞宿主启动，也不主动联网。
        workQueue.async { [weak self] in
            guard let self else { return }
            _ = self.loadCachedProfile(apply: false)
            self.postStatusChanged()
        }
    }

    deinit {
        if let backgroundObserver {
            NotificationCenter.default.removeObserver(backgroundObserver)
        }
    }

    // MARK: GnoixThreeAppBypassProviding

    public func status() -> GnoixThreeAppBypassStatus {
        stateLock.lock()
        let running = isRunning
        let ready = profileReady
        let msg = profileMessage
        let exploited = sessionExploited
        let last = lastResultMessage
        stateLock.unlock()
        return GnoixThreeAppBypassStatus(
            machine: machine,
            build: build,
            kernelUUID: kernelUUID,
            profileReady: ready,
            profileMessage: msg,
            isRunning: running,
            isSessionExploited: exploited,
            lastResultMessage: last,
            recentLogs: threeAppLogSink.snapshot()
        )
    }

    public func refreshProfile(allowNetwork: Bool) async throws -> GnoixThreeAppBypassStatus {
        guard beginRun() else { throw ThreeAppBypassError.alreadyRunning }
        do {
            try await ensureProfile(allowNetwork: allowNetwork, forceRefresh: true)
            endRun()
            return status()
        } catch {
            endRun()
            throw error
        }
    }

    public func executeBypass(allowNetwork: Bool) async throws -> GnoixThreeAppBypassResult {
        guard beginRun() else { throw ThreeAppBypassError.alreadyRunning }
        defer { endRun() }
        do {
            try await ensureProfile(allowNetwork: allowNetwork, forceRefresh: false)
            try checkCancelled()
            let outcome = try await runOnWorkQueue {
                try self.performBypassSync()
            }
            recordBypassOutcome(message: outcome.result.message, exploited: outcome.exploited)
            postStatusChanged()
            return outcome.result
        } catch {
            let isCancelled = (error as? ThreeAppBypassError) == .cancelled || isCancellationRequested()
            if isCancelled {
                cleanupExploitSession(reason: "cancelled")
            }
            let message = (error as? ThreeAppBypassError) == .cancelled ? "已取消" : error.localizedDescription
            let sessionAlive = ds_is_ready()
            recordBypassOutcome(message: message, exploited: sessionAlive)
            postStatusChanged()
            throw error
        }
    }

    public func cancelCurrentRun() {
        stateLock.lock()
        if isRunning {
            cancelRequested = true
            // 在持锁临界区内同步请求 C 侧取消，避免与下一轮 beginRun 的清位交错
            ds_request_cancel()
        }
        stateLock.unlock()
    }

    // MARK: Run state

    private func beginRun() -> Bool {
        stateLock.lock()
        if isRunning {
            stateLock.unlock()
            return false
        }
        // 在持锁临界区内清理上一次超时/后台取消遗留的 C 侧取消位，避免与 cancelCurrentRun 交错把新的取消请求抹掉
        krw_clear_cancel()
        isRunning = true
        cancelRequested = false
        stateLock.unlock()
        postStatusChanged()
        return true
    }

    private func endRun() {
        stateLock.lock()
        isRunning = false
        cancelRequested = false
        stateLock.unlock()
        postStatusChanged()
    }

    private func isCancellationRequested() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return cancelRequested
    }

    private func checkCancelled() throws {
        if isCancellationRequested() {
            throw ThreeAppBypassError.cancelled
        }
    }

    private func recordBypassOutcome(message: String, exploited: Bool) {
        stateLock.lock()
        lastResultMessage = message
        if exploited {
            sessionExploited = true
        }
        stateLock.unlock()
    }

    private func updateProfileState(_ ready: Bool, _ message: String) {
        stateLock.lock()
        profileReady = ready
        profileMessage = message
        stateLock.unlock()
        postStatusChanged()
    }

    private func postStatusChanged() {
        DispatchQueue.main.async {
            NotificationCenter.default.post(name: .gnoixThreeAppBypassStatusDidChange, object: nil)
        }
    }

    private func runOnWorkQueue<T>(_ work: @escaping () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            workQueue.async {
                do {
                    continuation.resume(returning: try work())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    // MARK: Profile

    private func cachePath() -> String {
        machine.withCString { m in
            build.withCString { b in
                String(cString: lara_profile_cached_path(m, b))
            }
        }
    }

    @discardableResult
    private func loadCachedProfile(apply: Bool) -> (Bool, String) {
        _ = apply
        // 必须通过 lara_profile_init 走完整校验：它才会设置 C 侧 gProfileReady 并检查结构不变量。
        if lara_profile_init(nil, nil), lara_profile_ready() {
            updateProfileState(true, "已缓存签名 Profile")
            return (true, "")
        }
        var err = [CChar](repeating: 0, count: 256)
        _ = machine.withCString { m in
            build.withCString { b in
                lara_profile_load_cached_signed(m, b, false, &err, err.count)
            }
        }
        let errDetail = String(cString: err)
        let invariantDetail = lara_profile_invariants_error().map { String(cString: $0) } ?? ""
        let msg = !invariantDetail.isEmpty
            ? invariantDetail
            : (errDetail.isEmpty ? "no-cache" : errDetail)
        updateProfileState(false, msg)
        return (false, msg)
    }

    private func ensureProfile(allowNetwork: Bool, forceRefresh: Bool) async throws {
        if machine.isEmpty || build.isEmpty {
            throw ThreeAppBypassError.unsupportedDevice("无法读取机型/系统 Build")
        }
        try checkCancelled()
        if !forceRefresh {
            let cached = try await runOnWorkQueue { self.loadCachedProfile(apply: true) }
            try checkCancelled()
            if cached.0 { return }
        } else {
            // 手动刷新但本地缓存有效时，仍先记住缓存作为网络失败回退。
            _ = try? await runOnWorkQueue { self.loadCachedProfile(apply: true) }
            try checkCancelled()
        }

        guard allowNetwork else {
            let cached = try await runOnWorkQueue { self.loadCachedProfile(apply: true) }
            if cached.0 { return }
            throw ThreeAppBypassError.profileUnavailable("本地无有效缓存，且已关闭联网获取")
        }

        let data: Data
        do {
            data = try await downloadProfileData()
        } catch {
            if isCancellationRequested() || (error as? ThreeAppBypassError) == .cancelled {
                throw ThreeAppBypassError.cancelled
            }
            let cached = try await runOnWorkQueue { self.loadCachedProfile(apply: true) }
            if cached.0 {
                updateProfileState(true, "网络获取失败，继续使用缓存 Profile（\(error.localizedDescription)）")
                return
            }
            updateProfileState(false, "网络获取失败：\(error.localizedDescription)")
            throw ThreeAppBypassError.profileFetchFailed(error.localizedDescription)
        }
        try checkCancelled()

        let outcome: (Bool, String) = try await runOnWorkQueue {
            var err = [CChar](repeating: 0, count: 256)
            let valid: Bool = data.withUnsafeBytes { raw in
                guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return false }
                return self.machine.withCString { m in
                    self.build.withCString { b in
                        lara_profile_verify_signed_bytes(ptr, raw.count, m, b, false, &err, err.count)
                    }
                }
            }
            guard valid else {
                let errText = String(cString: err)
                return (false, "签名校验失败：\(errText.isEmpty ? "invalid-profile" : errText)")
            }
            let path = self.cachePath()
            let url = URL(fileURLWithPath: path)
            do {
                try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                try data.write(to: url, options: .atomic)
            } catch {
                return (false, "Profile 缓存写入失败：\(error.localizedDescription)")
            }
            let initOK = lara_profile_init(nil, nil)
            if !initOK {
                try? FileManager.default.removeItem(at: url)
                let inv = lara_profile_invariants_error().map { String(cString: $0) } ?? "profile-invariant-failed"
                return (false, "Profile 应用失败：\(inv)")
            }
            return (true, "")
        }

        if outcome.0 {
            updateProfileState(true, "已获取并校验签名 Profile")
        } else {
            updateProfileState(false, outcome.1)
            throw ThreeAppBypassError.profileUnavailable(outcome.1)
        }
    }

    private func profileBaseURLs() -> [String] {
        var bases: [String] = []
        if let raw = UserDefaults.standard.string(forKey: Self.overrideProfileBaseDefaultsKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty {
            let trimmed = raw.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if trimmed.lowercased().hasPrefix("https://") {
                bases.append(trimmed)
            }
        }
        for base in [Self.primaryProfileBase, Self.fallbackProfileBase] where !bases.contains(where: { $0.caseInsensitiveCompare(base) == .orderedSame }) {
            bases.append(base)
        }
        return bases
    }

    private func downloadProfileData() async throws -> Data {
        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.timeoutIntervalForRequest = 12
        sessionConfig.timeoutIntervalForResource = 20
        sessionConfig.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        sessionConfig.urlCache = nil
        sessionConfig.httpAdditionalHeaders = ["User-Agent": "Gnoix-ThreeAppBypass/1.1"]
        let session = URLSession(configuration: sessionConfig)
        defer { session.finishTasksAndInvalidate() }

        let encodedMachine = machine.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? machine
        let encodedBuild = build.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? build
        var lastError = "未知错误"

        for base in profileBaseURLs() {
            try checkCancelled()
            guard let url = URL(string: "\(base)/profile/\(encodedMachine)/\(encodedBuild).json") else { continue }
            var request = URLRequest(url: url)
            request.timeoutInterval = 12
            do {
                // 流式读取并限制 2MB 上限：响应头超限直接拒绝，读取中累计超限立即中止，避免被异常/劫持服务器推送超大 body
                let maxProfileBytes = 2 * 1024 * 1024
                let (bytes, response) = try await session.bytes(for: request)
                if response.expectedContentLength > Int64(maxProfileBytes) {
                    lastError = "下载 Profile 失败（响应体超过 2MB 上限）"
                    continue
                }
                try checkCancelled()
                let status = (response as? HTTPURLResponse)?.statusCode ?? 0
                if status == 200 {
                    var data = Data()
                    data.reserveCapacity(64 * 1024)
                    var exceeded = false
                    for try await byte in bytes {
                        data.append(byte)
                        if data.count > maxProfileBytes {
                            exceeded = true
                            break
                        }
                    }
                    try checkCancelled()
                    if exceeded {
                        lastError = "下载 Profile 失败（响应体超过 2MB 上限，已中止）"
                        continue
                    }
                    if !data.isEmpty {
                        return data
                    }
                    lastError = "下载 Profile 失败（响应为空）"
                } else if status == 404 {
                    lastError = "该机型/系统 Build 暂无签名 Profile（HTTP 404）"
                } else {
                    lastError = "下载 Profile 失败（HTTP \(status)）"
                }
            } catch {
                lastError = error.localizedDescription
            }
        }
        throw ThreeAppBypassError.profileFetchFailed(lastError)
    }

    // MARK: Exploit + xattr removal

    /// 清理当前已保留的内核会话（进入后台 / 取消 / 超时）
    private func cleanupExploitSession(reason: String) {
        workQueue.async { [weak self] in
            guard let self else { return }
            let wasReady = ds_is_ready()
            if wasReady {
                // 先还原 sbx ext 改写（需内核写仍可用），再释放会话。
                sbx_restore_escape()
                threeAppLogSink.append("[session] 释放内核读写会话（\(reason)）")
                ds_fini()
            }
            self.stateLock.lock()
            let hadSession = self.sessionExploited
            self.sessionExploited = false
            self.stateLock.unlock()
            if wasReady || hadSession {
                self.postStatusChanged()
            }
        }
    }

    private func performBypassSync() throws -> (result: GnoixThreeAppBypassResult, exploited: Bool) {
        try checkCancelled()
        // 再次核验并应用缓存 Profile，避免使用旧 Profile 状态进入内核操作。
        guard lara_profile_init(nil, nil), lara_profile_ready() else {
            let detail = lara_profile_invariants_error().map { String(cString: $0) } ?? "Profile 再次校验失败"
            throw ThreeAppBypassError.profileUnavailable(detail)
        }

        try checkCancelled()
        // 同一前台会话内成功过的内核读写会话直接复用，避免每次突破都重新执行 exploit / KASLR leak / carrier 建立
        if ds_is_ready() {
            threeAppLogSink.append("[session] 复用已就绪内核读写会话，跳过重复 exploit")
        } else {
            let runResult = ds_run()
            if isCancellationRequested() || runResult == -99 {
                ds_fini()
                stateLock.lock()
                sessionExploited = false
                stateLock.unlock()
                throw ThreeAppBypassError.cancelled
            }
            guard runResult == 0, ds_is_ready() else {
                ds_fini()
                stateLock.lock()
                sessionExploited = false
                stateLock.unlock()
                throw ThreeAppBypassError.exploitFailed(runResult)
            }
            stateLock.lock()
            sessionExploited = true
            stateLock.unlock()
            postStatusChanged()
        }

        // 修复(1.2.5)：不再前台常驻 carrier。无论成功/失败/取消，
        // 本轮结束先还原 sbx 改写再 ds_fini 释放内核会话。
        // （复用已就绪会话的旧优化取消：每轮重新 ds_run，换取状态干净。）
        defer {
            if ds_is_ready() {
                sbx_restore_escape()
                ds_fini()
                stateLock.lock()
                sessionExploited = false
                stateLock.unlock()
                threeAppLogSink.append("[session] 本轮结束，已还原沙盒改写并释放内核会话")
            }
        }
        let sbxResult = sbx_escape(ds_get_our_proc())
        if sbxResult == 0 || sbxResult == -2 {
            if sbxResult == 0 {
                threeAppLogSink.append("[sbx] 沙盒逃逸成功")
            } else {
                threeAppLogSink.append("[沙盒][sbx] 文件写成功但 xattr 探针受限，继续尝试扩展放宽")
            }
            let widenRC = sbx_widen_active_extension()
            threeAppLogSink.append("[沙盒] Vesper-style 零长度扩展 rc=\(widenRC)")
        } else {
            throw ThreeAppBypassError.sandboxEscapeFailed(sbxResult)
        }

        let results = Self.performXattrRemoval(shouldCancel: { self.isCancellationRequested() })
        // 处理期间收到取消请求时按取消语义返回（已完成的目录不回滚，但不再继续处理剩余 App）
        if isCancellationRequested() {
            throw ThreeAppBypassError.cancelled
        }
        let removed = results.filter { $0.outcome == .removed }.count
        let absent = results.filter { $0.outcome == .alreadyAbsent }.count
        let failed = results.filter { !$0.outcome.isSuccess }.count

        let message: String
        let success: Bool
        if results.isEmpty {
            success = false
            message = "未找到可处理的侧载应用（需带 embedded.mobileprovision）"
        } else if failed > 0 {
            success = false
            let firstFailure = results.first(where: { !$0.outcome.isSuccess })?.outcome.label ?? "未知错误"
            message = "移除 \(removed) 个，无需处理 \(absent) 个，失败 \(failed) 个（\(firstFailure)）"
        } else {
            success = true
            message = "移除 \(removed) 个，无需处理 \(absent) 个"
        }
        let result = GnoixThreeAppBypassResult(
            success: success,
            message: message,
            removedCount: removed,
            alreadyAbsentCount: absent,
            failedCount: failed
        )
        return (result, false)
    }

    private struct AppResult {
        let name: String
        let bundleID: String
        let outcome: Outcome

        enum Outcome: Equatable {
            case removed
            case alreadyAbsent
            case failed(String)

            var isSuccess: Bool {
                switch self {
                case .removed, .alreadyAbsent: return true
                case .failed: return false
                }
            }

            var label: String {
                switch self {
                case .removed: return "已移除限制标记"
                case .alreadyAbsent: return "无需处理"
                case .failed(let reason): return reason
                }
            }
        }
    }

    // 原始属主/权限/flags 落盘：多轮运行以首次记录为准，防止已改状态被当原始值。
    private static func recordedMetadata(for path: String) -> [String: Int]? {
        let all = UserDefaults.standard.dictionary(forKey: metadataRecordKey) as? [String: [String: Int]]
        return all?[path]
    }
    private static func recordMetadataIfAbsent(path: String, uid: uid_t, gid: gid_t, mode: mode_t, flags: UInt32) {
        var all = (UserDefaults.standard.dictionary(forKey: metadataRecordKey) as? [String: [String: Int]]) ?? [:]
        if all[path] == nil {
            all[path] = ["uid": Int(uid), "gid": Int(gid), "mode": Int(mode), "flags": Int(flags)]
            UserDefaults.standard.set(all, forKey: metadataRecordKey)
            UserDefaults.standard.synchronize()
        }
    }
    private static func clearMetadataRecord(path: String) {
        var all = (UserDefaults.standard.dictionary(forKey: metadataRecordKey) as? [String: [String: Int]]) ?? [:]
        if all.removeValue(forKey: path) != nil {
            UserDefaults.standard.set(all, forKey: metadataRecordKey)
            UserDefaults.standard.synchronize()
        }
    }

    private static func restoreBundleMetadata(
        path: String,
        uid: uid_t,
        gid: gid_t,
        mode: mode_t,
        flags: UInt32,
        restoreFlags: Bool
    ) -> Bool {
        var ok = true
        if uid != 501 || gid != 501 {
            ok = path.withCString { apfs_own($0, uid, gid) } == 0
        }
        let modOK = path.withCString { apfs_mod($0, mode) } == 0
        ok = ok && modOK
        if restoreFlags {
            let flagOK = path.withCString { apfs_set_flags($0, flags) } == 0
            ok = ok && flagOK
        }
        if ok {
            var st = stat()
            ok = stat(path, &st) == 0 &&
                st.st_uid == uid &&
                st.st_gid == gid &&
                st.st_mode == mode &&
                (!restoreFlags || UInt32(st.st_flags) == flags)
        }
        return ok
    }

    private static func performXattrRemoval(shouldCancel: () -> Bool) -> [AppResult] {
        let fm = FileManager.default
        let roots = [
            "/private/var/containers/Bundle/Application",
            "/var/containers/Bundle/Application"
        ]
        var seen = Set<String>()
        var results: [AppResult] = []
        var cancelled = false

        rootLoop: for root in roots {
            guard let entries = try? fm.contentsOfDirectory(atPath: root) else { continue }
            for uuid in entries {
                let dir = root + "/" + uuid
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: dir, isDirectory: &isDir), isDir.boolValue else { continue }
                guard let apps = try? fm.contentsOfDirectory(atPath: dir) else { continue }
                for app in apps where app.hasSuffix(".app") {
                    // 每个 App 处理前响应取消请求（超时或后台取消后不再继续改动剩余 App 目录的属主/权限/flags）
                    if shouldCancel() {
                        cancelled = true
                        break rootLoop
                    }
                    let bundlePath = dir + "/" + app
                    let normalized = bundlePath.hasPrefix("/private/")
                        ? String(bundlePath.dropFirst(8))
                        : bundlePath
                    if seen.contains(normalized) { continue }
                    seen.insert(normalized)

                    let profilePath = bundlePath + "/embedded.mobileprovision"
                    guard access(profilePath, F_OK) == 0 else { continue }

                    let infoPath = bundlePath + "/Info.plist"
                    let info = NSDictionary(contentsOfFile: infoPath) as? [String: Any]
                    let name = (info?["CFBundleDisplayName"] as? String)
                        ?? (info?["CFBundleName"] as? String)
                        ?? app
                    let bundleID = (info?["CFBundleIdentifier"] as? String) ?? "unknown"

                    if access(bundlePath, F_OK) != 0 {
                        results.append(AppResult(name: name, bundleID: bundleID, outcome: .failed("路径不存在")))
                        continue
                    }

                    // 先检查是否真的存在免费 Profile 标记；已无标记（例如 P12 签名应用或已突破）不碰 APFS 所有权。
                    errno = 0
                    let existingSize = getxattr(bundlePath, xattrKey, nil, 0, 0, 0)
                    if existingSize < 0 && errno == ENOATTR {
                        results.append(AppResult(name: name, bundleID: bundleID, outcome: .alreadyAbsent))
                        continue
                    }
                    if existingSize < 0 {
                        let reason = String(cString: strerror(errno))
                        results.append(AppResult(name: name, bundleID: bundleID, outcome: .failed("读取限制标记失败：\(reason)")))
                        continue
                    }

                    // 自研实验：在改动 APFS 之前，先直接尝试 removexattr；失败则对目标 bundle
                    // 申请/consume 真实 sandbox token（含 /var 与 /private/var 两种路径）再重试。
                    var preRemoved = false
                    var preAlready = false
                    errno = 0
                    let directPre = removexattr(bundlePath, xattrKey, 0)
                    let directPreErrno = errno
                    threeAppLogSink.append("[沙盒][xattr] \(name): 预尝试直接 removexattr rc=\(directPre) errno=\(directPreErrno)")
                    if directPre == 0 {
                        preRemoved = true
                    } else if directPreErrno == ENOATTR {
                        preAlready = true
                    } else {
                        let classes = ["com.apple.app-sandbox.read-write",
                                       "com.apple.security.exception.files.absolute-path.read-write"]
                        var altPath = bundlePath
                        if altPath.hasPrefix("/private/") { altPath = String(altPath.dropFirst(8)) }
                        for tryPath in [bundlePath, altPath] {
                            for cls in classes {
                                var handle: Int64 = -1
                                let trc = tryPath.withCString { p in
                                    cls.withCString { c in sbx_issue_path_token(p, c, &handle) }
                                }
                                if trc == 0 {
                                    errno = 0
                                    let r = tryPath.withCString { removexattr($0, xattrKey, 0) }
                                    let e = errno
                                    threeAppLogSink.append("[沙盒][xattr] \(name): token \(cls) path=\(tryPath) handle=\(handle) remove rc=\(r) errno=\(e)")
                                    if r == 0 { preRemoved = true; break }
                                    if e == ENOATTR { preAlready = true; break }
                                } else {
                                    threeAppLogSink.append("[沙盒][xattr] \(name): token \(cls) path=\(tryPath) 申请失败 rc=\(trc)")
                                }
                            }
                            if preRemoved || preAlready { break }
                        }
                    }
                    if preRemoved {
                        Self.clearMetadataRecord(path: bundlePath)
                        threeAppLogSink.append("[xattr] \(name): 已通过沙盒扩展直接移除限制标记")
                        results.append(AppResult(name: name, bundleID: bundleID, outcome: .removed))
                        continue
                    }
                    if preAlready {
                        Self.clearMetadataRecord(path: bundlePath)
                        results.append(AppResult(name: name, bundleID: bundleID, outcome: .alreadyAbsent))
                        continue
                    }

                    // 记录原始属主，改动后必须恢复，避免永久改变 App 包目录权限。
                    var pathStat = stat()
                    guard stat(bundlePath, &pathStat) == 0 else {
                        let reason = String(cString: strerror(errno))
                        results.append(AppResult(name: name, bundleID: bundleID, outcome: .failed("stat 失败：\(reason)")))
                        continue
                    }
                    // 以落盘记录为准（首次记录后不覆盖），无记录才用当前 stat 并落盘。
                    Self.recordMetadataIfAbsent(path: bundlePath,
                                                uid: uid_t(pathStat.st_uid),
                                                gid: gid_t(pathStat.st_gid),
                                                mode: mode_t(pathStat.st_mode),
                                                flags: UInt32(pathStat.st_flags))
                    let recorded = Self.recordedMetadata(for: bundlePath)
                    let originalUID = uid_t(recorded?["uid"] ?? Int(pathStat.st_uid))
                    let originalGID = gid_t(recorded?["gid"] ?? Int(pathStat.st_gid))
                    let originalMode = mode_t(recorded?["mode"] ?? Int(pathStat.st_mode))
                    let originalFlags = UInt32(recorded?["flags"] ?? Int(pathStat.st_flags))
                    // UF_IMMUTABLE / UF_APPEND / SF_IMMUTABLE / SF_APPEND / SF_RESTRICTED
                    let blockingFlagMask: UInt32 = 0x0000_0002 | 0x0000_0004 | 0x0002_0000 | 0x0004_0000 | 0x0008_0000
                    let flagsToClear = originalFlags & blockingFlagMask

                    let ownResult = bundlePath.withCString { path in
                        apfs_own(path, uid_t(501), gid_t(501))
                    }
                    // lara-f2 PR #169：部分 App 目录带有阻止 xattr 修改的 APFS 权限/immutable 标志，
                    // 仅 chown 仍会 removexattr EPERM；必须同时把目录 mode 设为可写 0755 再移除。
                    let modResult: Int32 = ownResult == 0 ? bundlePath.withCString { path in
                        apfs_mod(path, mode_t(S_IFDIR | 0o755))
                    } : -1
                    var flagsChanged = false
                    var flagsClearFailed = false
                    if ownResult == 0 && modResult == 0 && flagsToClear != 0 {
                        let newFlags = originalFlags & ~flagsToClear
                        let flagResult = bundlePath.withCString { path in
                            apfs_set_flags(path, newFlags)
                        }
                        flagsChanged = flagResult == 0
                        flagsClearFailed = flagResult != 0
                        if flagResult != 0 {
                            threeAppLogSink.append("[xattr] \(name): 清除目录 flags 失败 flags=0x\(String(originalFlags, radix: 16)) rc=\(flagResult)")
                        }
                    }
                    if ownResult != 0 || modResult != 0 {
                        let restoreOK = Self.restoreBundleMetadata(
                            path: bundlePath,
                            uid: originalUID,
                            gid: originalGID,
                            mode: originalMode,
                            flags: originalFlags,
                            restoreFlags: flagsChanged
                        )
                        let suffix = restoreOK ? "" : "；恢复原属性失败"
                        let detail = "APFS 准备目录失败(own=\(ownResult), mod=\(modResult), flags=0x\(String(originalFlags, radix: 16)))\(suffix)"
                        threeAppLogSink.append("[xattr] \(name): \(detail)")
                        results.append(AppResult(name: name, bundleID: bundleID, outcome: .failed(detail)))
                        continue
                    }

                    errno = 0
                    let removeResult = removexattr(bundlePath, xattrKey, 0)
                    let removeErrno = errno

                    // 无论 removexattr 成功与否，都恢复原始属主、权限位与 flags。
                    let restoreOK = Self.restoreBundleMetadata(
                        path: bundlePath,
                        uid: originalUID,
                        gid: originalGID,
                        mode: originalMode,
                        flags: originalFlags,
                        restoreFlags: flagsChanged
                    )

                    if removeResult == 0 {
                        if restoreOK {
                            Self.clearMetadataRecord(path: bundlePath)
                            threeAppLogSink.append("[xattr] \(name): 已移除限制标记")
                            results.append(AppResult(name: name, bundleID: bundleID, outcome: .removed))
                        } else {
                            results.append(AppResult(name: name, bundleID: bundleID, outcome: .failed("已移除标记但恢复属主失败(\(originalUID):\(originalGID))")))
                        }
                    } else if removeErrno == ENOATTR {
                        if restoreOK {
                            Self.clearMetadataRecord(path: bundlePath)
                            results.append(AppResult(name: name, bundleID: bundleID, outcome: .alreadyAbsent))
                        } else {
                            results.append(AppResult(name: name, bundleID: bundleID, outcome: .failed("恢复属主失败(\(originalUID):\(originalGID))")))
                        }
                    } else {
                        let reason = String(cString: strerror(removeErrno))
                        let suffix = restoreOK ? "" : "；且恢复原属性失败"
                        let detail = (flagsClearFailed ? "清除目录 flags 失败；" : "") + "removexattr：\(reason)\(suffix)"
                        threeAppLogSink.append("[xattr] \(name): \(detail) (errno=\(removeErrno), mode=\(String(originalMode, radix: 8)), flags=0x\(String(originalFlags, radix: 16)), uid=\(originalUID), gid=\(originalGID))")
                        results.append(AppResult(name: name, bundleID: bundleID, outcome: .failed(detail)))
                    }
                }
            }
        }
        if cancelled {
            threeAppLogSink.append("[xattr] 收到取消请求，已中止剩余应用处理（已处理 \(results.count) 个）")
        }

        sync()
        return results
    }
}
