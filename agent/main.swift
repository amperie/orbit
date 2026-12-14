import Foundation
import Security
import Darwin

struct Schedule: Codable {
    let enabled: Bool
    let start: String
    let end: String
    func validate() throws {
        let pattern = #"\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\z"#
        guard start.range(of: pattern, options: .regularExpression) != nil,
              end.range(of: pattern, options: .regularExpression) != nil else { throw Failure.invalidPolicy }
        func minutes(_ value: String) -> Int? {
            let parts = value.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 2, parts[0].count == 2, parts[1].count == 2,
                  let hour = Int(parts[0]), let minute = Int(parts[1]),
                  (0..<24).contains(hour), (0..<60).contains(minute) else { return nil }
            return hour * 60 + minute
        }
        guard let a = minutes(start), let b = minutes(end), a != b else { throw Failure.invalidPolicy }
    }
    func isBlocked(at date: Date, zone: TimeZone) -> Bool {
        guard enabled else { return false }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        let parts = calendar.dateComponents([.hour, .minute], from: date)
        let minute = (parts.hour ?? 0) * 60 + (parts.minute ?? 0)
        let startParts = start.split(separator: ":").compactMap { Int($0) }
        let endParts = end.split(separator: ":").compactMap { Int($0) }
        let a = startParts[0] * 60 + startParts[1], b = endParts[0] * 60 + endParts[1]
        return a < b ? (minute >= a && minute < b) : (minute >= a || minute < b)
    }
}
struct AppSpecificRule: Codable {
    let schedule: Schedule
    let minutes: Int?
}
struct Quota: Codable {
    let enabled: Bool
    let bundleId: String
    let minutes: Int
}
struct QuotaState: Codable {
    let enabled: Bool
    let bundleId: String
    let usedSeconds: Double
    let limitSeconds: Int
    let exceeded: Bool
    let monitoringFresh: Bool
    let day: String
}
struct WebsiteOverride: Codable {
    let mode: String
    let until: String
}
struct WebsitePolicy: Codable {
    let schoolDomains: [String]
    let schedule: Schedule
    let override: WebsiteOverride?
    let blockOnFailure: Bool

    func isSchool(now: Date?, zone: TimeZone?) -> Bool {
        guard let now, let zone else { return schedule.enabled || override?.mode == "school" }
        if let override, let expiration = ISO8601DateFormatter().date(from: override.until), expiration > now {
            return override.mode == "school"
        }
        return schedule.isBlocked(at: now, zone: zone)
    }
}

struct ControlMode: Codable {
    let id: String
    let name: String
    let allowOnly: Bool
    let allowDomains: [String]
    let blockDomains: [String]
    let blockApps: [String]
    let schedule: Schedule
}
struct ModePolicy: Codable {
    let modes: [ControlMode]
    let manualMode: String?
    let blockOnFailure: Bool

    func selected(now: Date?, zone: TimeZone?) -> ControlMode? {
        if let manualMode { return modes.first { $0.id == manualMode } }
        let scheduled = modes.first { mode in
            guard mode.schedule.enabled else { return false }
            guard let now, let zone else { return true }
            return mode.schedule.isBlocked(at: now, zone: zone)
        }
        return scheduled ?? modes.first { $0.id == "afterSchool" }
    }
}

struct AppRule: Codable {
    let name: String
    let bundleId: String
    let blocked: Bool
    let processRegex: String?
}
struct Policy: Codable {
    let schemaVersion: Int
    let revision: Int
    let apps: [AppRule]
    let serverTimeUTC: String?
    let enforcementTimeZone: String?
    let schedule: Schedule?
    let quota: Quota?
    let quotaState: QuotaState?
    let appSchedules: [String: Schedule]?
    let appRules: [String: AppSpecificRule]?
    let appQuotaStates: [String: QuotaState]?
    let overrides: [String: String]?
    let blockedDomains: [String]?
    let websitePolicy: WebsitePolicy?
    let modePolicy: ModePolicy?
    let supportsReportedPolicy: Bool?
    private enum CodingKeys: String, CodingKey { case schemaVersion, revision, apps, serverTimeUTC, enforcementTimeZone, schedule, quota, quotaState, appSchedules, appRules, appQuotaStates, overrides, blockedDomains, websitePolicy, modePolicy, supportsReportedPolicy }
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try values.decode(Int.self, forKey: .schemaVersion)
        revision = try values.decode(Int.self, forKey: .revision)
        apps = try values.decode([AppRule].self, forKey: .apps)
        serverTimeUTC = try values.decodeIfPresent(String.self, forKey: .serverTimeUTC)
        enforcementTimeZone = try values.decodeIfPresent(String.self, forKey: .enforcementTimeZone)
        schedule = try values.decodeIfPresent(Schedule.self, forKey: .schedule)
        quota = try values.decodeIfPresent(Quota.self, forKey: .quota)
        quotaState = try values.decodeIfPresent(QuotaState.self, forKey: .quotaState)
        appSchedules = try values.decodeIfPresent([String: Schedule].self, forKey: .appSchedules)
        appRules = try values.decodeIfPresent([String: AppSpecificRule].self, forKey: .appRules)
        appQuotaStates = try values.decodeIfPresent([String: QuotaState].self, forKey: .appQuotaStates)
        overrides = try values.decodeIfPresent([String: String].self, forKey: .overrides)
        supportsReportedPolicy = try values.decodeIfPresent(Bool.self, forKey: .supportsReportedPolicy)
        modePolicy = try values.decodeIfPresent(ModePolicy.self, forKey: .modePolicy)
        websitePolicy = try values.decodeIfPresent(WebsitePolicy.self, forKey: .websitePolicy)
        blockedDomains = values.contains(.blockedDomains) ? try values.decode([String].self, forKey: .blockedDomains) : []
    }
    func validate() throws {
        guard schemaVersion == 1, revision > 0, revision < 9_007_199_254_740_992, apps.count <= 100 else { throw Failure.invalidPolicy }
        if let schedule = schedule { try schedule.validate() }
        for (_, rule) in appSchedules ?? [:] { try rule.validate() }
        for (_, rule) in appRules ?? [:] {
            try rule.schedule.validate()
            if let minutes = rule.minutes, !(1...1440).contains(minutes) { throw Failure.invalidPolicy }
        }
        if let quota = quota {
            guard quota.minutes >= 1, quota.minutes <= 1440,
                  (!quota.enabled || apps.contains(where: { $0.bundleId == quota.bundleId && $0.processRegex == nil }))
            else { throw Failure.invalidPolicy }
        }
        if let state = quotaState {
            guard state.usedSeconds.isFinite, state.usedSeconds >= 0,
                  state.limitSeconds > 0, state.day.count == 10
            else { throw Failure.invalidPolicy }
        }
        for (id, state) in appQuotaStates ?? [:] {
            guard state.bundleId == id, state.usedSeconds.isFinite,
                  state.usedSeconds >= 0, state.limitSeconds > 0,
                  state.day.count == 10 else { throw Failure.invalidPolicy }
        }
        if let zone = enforcementTimeZone, TimeZone(identifier: zone) == nil { throw Failure.invalidPolicy }
        let appIDs = Set(apps.map(\.bundleId))
        guard (appRules ?? [:]).keys.allSatisfy({ appIDs.contains($0) }),
              (appSchedules ?? [:]).keys.allSatisfy({ appIDs.contains($0) }),
              (appQuotaStates ?? [:]).keys.allSatisfy({ appIDs.contains($0) }),
              (overrides ?? [:]).keys.allSatisfy({ appIDs.contains($0) })
        else { throw Failure.invalidPolicy }
        var seen = Set<String>()
        for app in apps {
            guard !app.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, app.name.unicodeScalars.count <= 80,
                  app.bundleId.count <= 255,
                  app.bundleId.range(of: "^[A-Za-z0-9_-]+(?:\\.[A-Za-z0-9_-]+)+$", options: .regularExpression) != nil,
                  (app.bundleId == "com.apple.Safari" || !app.bundleId.lowercased().hasPrefix("com.apple.")),
                  !app.bundleId.lowercased().hasPrefix("com.side-forge.orbit."),
                  seen.insert(app.bundleId).inserted else { throw Failure.invalidPolicy }
            if let pattern = app.processRegex {
                guard app.bundleId.range(of: #"\Aorg\.orbit\.process-regex\.[a-f0-9]{32}\z"#, options: .regularExpression) != nil,
                      (1...255).contains(pattern.unicodeScalars.count),
                      !pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      pattern.rangeOfCharacter(from: .controlCharacters) == nil,
                      (try? NSRegularExpression(pattern: pattern)) != nil,
                      appRules?[app.bundleId]?.minutes == nil else { throw Failure.invalidPolicy }
            } else if app.bundleId.lowercased().hasPrefix("org.orbit.process-regex.") {
                throw Failure.invalidPolicy
            }
        }
        try validateDomains(blockedDomains ?? [])
        if let modePolicy {
            let ids = Set(modePolicy.modes.map(\.id))
            guard (1...12).contains(modePolicy.modes.count), ids.count == modePolicy.modes.count,
                  modePolicy.manualMode.map(ids.contains) ?? true else { throw Failure.invalidPolicy }
            for mode in modePolicy.modes {
                guard mode.id != "baseline",
                      mode.id.range(of: #"\A[A-Za-z][A-Za-z0-9-]{0,47}\z"#, options: .regularExpression) != nil,
                      (1...40).contains(mode.name.unicodeScalars.count),
                      Set(mode.blockApps).count == mode.blockApps.count,
                      Set(mode.blockApps).isSubset(of: appIDs) else { throw Failure.invalidPolicy }
                try mode.schedule.validate()
                try validateDomains(mode.allowDomains)
                try validateDomains(mode.blockDomains)
            }
        }
        if let websitePolicy {
            try websitePolicy.schedule.validate()
            try validateDomains(websitePolicy.schoolDomains)
            if let override = websitePolicy.override {
                guard ["school", "afterSchool"].contains(override.mode),
                      ISO8601DateFormatter().date(from: override.until) != nil else { throw Failure.invalidPolicy }
            }
            if (websitePolicy.schedule.enabled || websitePolicy.override?.mode == "school") && websitePolicy.schoolDomains.isEmpty {
                throw Failure.invalidPolicy
            }
        }
    }
    func chromePolicy(now: Date?) -> [String: Any] {
        let zone = enforcementTimeZone.flatMap(TimeZone.init(identifier:))
        if let modePolicy {
            let mode = modePolicy.selected(now: now, zone: zone)
            return ["revision": revision, "mode": mode?.id ?? "baseline",
                    "allowOnly": mode?.allowOnly ?? false, "allowDomains": mode?.allowDomains ?? [],
                    "blockDomains": mode?.blockDomains ?? []]
        }
        let school = websitePolicy?.isSchool(now: now, zone: zone) ?? false
        return ["revision": revision, "mode": school ? "school" : "afterSchool",
                "domains": school ? (websitePolicy?.schoolDomains ?? []) : (blockedDomains ?? [])]
    }

    private func validateDomains(_ domains: [String]) throws {
        guard domains.count <= 100, Set(domains).count == domains.count else { throw Failure.invalidPolicy }
        for host in domains {
            let labels = host.split(separator: ".", omittingEmptySubsequences: false)
            guard host.utf8.count <= 253, labels.count >= 2, let tld = labels.last,
                  tld.range(of: "[a-z]", options: .regularExpression) != nil,
                  tld.range(of: "^0x[0-9a-f]+$", options: .regularExpression) == nil,
                  labels.allSatisfy({ $0.range(of: #"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z"#, options: .regularExpression) != nil })
            else { throw Failure.invalidPolicy }
        }
    }
}
struct Settings: Decodable {
    let serverURL: String
    let deviceToken: String
    private enum CodingKeys: String, CodingKey { case serverURL, deviceToken }
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        serverURL = try values.decodeIfPresent(String.self, forKey: .serverURL) ?? "https://orbit.side-forge.com"
        deviceToken = try values.decode(String.self, forKey: .deviceToken)
    }
    func validate(development: Bool = false) throws {
        guard let url = URLComponents(string: serverURL),
              url.scheme == "https" || (development && url.scheme == "http" && ["127.0.0.1", "localhost", "::1", "[::1]"].contains(url.host ?? "")),
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil,
              url.query == nil, url.fragment == nil, url.path.isEmpty || url.path == "/",
              (32...512).contains(deviceToken.utf8.count),
              deviceToken.utf8.allSatisfy({ $0 >= 33 && $0 <= 126 }) else { throw Failure.invalidSettings }
    }
    var baseURL: String { serverURL.hasSuffix("/") ? String(serverURL.dropLast()) : serverURL }
    var canonicalOrigin: String {
        // Used only after validate() has established a complete HTTPS origin.
        var url = URLComponents(string: serverURL)!
        url.host = url.host?.lowercased()
        url.path = ""
        if url.port == 443 { url.port = nil }
        return url.string!
    }
}
enum Failure: Error { case invalidPolicy, invalidSettings, serverRejected, timeout, rollback }
// Packaging substitutes this placeholder in a staging copy, never in source.
let buildVersion = "__ORBIT_BUILD_VERSION__"
let daemonVersion = buildVersion.hasPrefix("__") ? "0.3.0-dev" : buildVersion
let decoder = JSONDecoder()
struct RuntimeOptions {
    var development = false
    var dryRun = false
    var stateDirectory = "/Library/Application Support/Orbit"
    var pollSeconds: Double = 60
    static func parse(_ arguments: [String]) throws -> RuntimeOptions {
        var result = RuntimeOptions()
        result.development = arguments.contains("--dev")
        result.dryRun = result.development && !arguments.contains("--enforce")
        if result.development { result.stateDirectory = ".dev/agent"; result.pollSeconds = 3 }
        var index = 0
        while index < arguments.count {
            let arg = arguments[index]
            switch arg {
            case "--dev": break
            case "--enforce": guard result.development else { throw Failure.invalidSettings }
            case "--state-dir", "--poll-seconds":
                guard result.development, index + 1 < arguments.count else { throw Failure.invalidSettings }
                index += 1
                if arg == "--state-dir" { result.stateDirectory = arguments[index] }
                else {
                    guard let interval = Double(arguments[index]), interval.isFinite, interval >= 1, interval <= 3600 else { throw Failure.invalidSettings }
                    result.pollSeconds = interval
                }
            default: throw Failure.invalidSettings
            }
            index += 1
        }
        return result
    }
}
func log(_ message: String) { print("[Orbit] \(message)"); fflush(stdout) }
var tracedChromePIDs: Set<Int32> = []
var syncError = ""
var enforcementError = ""
let policyLock = NSLock()
var active: Policy?
// Server UTC anchor is advanced using monotonic uptime, not the user's clock.
// It is intentionally memory-only: reboot/offline time is not trustworthy.
var trustedTime: (utc: Date, uptime: TimeInterval)?
var lastQuotaSyncUptime: TimeInterval?
let trustedFormatter = ISO8601DateFormatter()
trustedFormatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
func continuousUptime() -> TimeInterval {
    var scale = mach_timebase_info_data_t()
    mach_timebase_info(&scale)
    return Double(mach_continuous_time()) * Double(scale.numer) / Double(scale.denom) / 1_000_000_000
}
func trustedNow() -> Date? {
    guard let anchor = trustedTime else { return nil }
    let elapsed = continuousUptime() - anchor.uptime
    guard elapsed >= 0, elapsed < 86400 else { return nil }
    return anchor.utc.addingTimeInterval(elapsed)
}

func request(_ settings: Settings, _ path: String, body: Data? = nil) throws -> Data {
    guard let url = URL(string: settings.baseURL + path) else { throw Failure.invalidSettings }
    var req = URLRequest(url: url, timeoutInterval: 20)
    req.setValue("Bearer " + settings.deviceToken, forHTTPHeaderField: "Authorization")
    if let body = body {
        req.httpMethod = "POST"; req.httpBody = body
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
    }
    // No redirects: never forward device credentials to another host.
    final class Delegate: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
    }
    let session = URLSession(configuration: .ephemeral, delegate: Delegate(), delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    let semaphore = DispatchSemaphore(value: 0)
    final class ResultBox: @unchecked Sendable { var result: Result<Data, Error>? }
    let box = ResultBox()
    session.dataTask(with: req) { data, response, error in
        if let error = error { box.result = .failure(error) }
        else if let response = response as? HTTPURLResponse, response.statusCode == 200, let data = data, data.count <= 65536 { box.result = .success(data) }
        else { box.result = .failure(Failure.serverRejected) }
        semaphore.signal()
    }.resume()
    guard semaphore.wait(timeout: .now() + 25) == .success else { throw Failure.timeout }
    return try box.result!.get()
}

func blockedAppIdentifiers(_ policy: Policy?) -> Set<String> {
    guard let policy = policy else { return [] }
    policyLock.lock()
    let scheduleBlocked: Bool
    if let schedule = policy.schedule, schedule.enabled {
        if let now = trustedNow(), let identifier = policy.enforcementTimeZone,
           let zone = TimeZone(identifier: identifier) {
            scheduleBlocked = schedule.isBlocked(at: now, zone: zone)
        } else {
            // Fail closed for scheduled apps if time cannot be verified.
            scheduleBlocked = true
        }
    } else {
        scheduleBlocked = false
    }
    let quotaBlocked: Bool
    if let quota = policy.quota, quota.enabled {
        let recentlySynced = lastQuotaSyncUptime.map {
            let age = continuousUptime() - $0
            return age >= 0 && age <= 180
        } ?? false
        let state = policy.quotaState
        quotaBlocked = !recentlySynced || trustedNow() == nil ||
            state == nil || state!.bundleId != quota.bundleId ||
            !state!.monitoringFresh || state!.exceeded || {
                guard let current = trustedNow(),
                      let name = policy.enforcementTimeZone,
                      let tz = TimeZone(identifier: name) else { return true }
                var calendar = Calendar(identifier: .gregorian)
                calendar.timeZone = tz
                let p = calendar.dateComponents([.year, .month, .day], from: current)
                return state!.day != String(format: "%04d-%02d-%02d", p.year!, p.month!, p.day!)
            }()
    } else { quotaBlocked = false }
    let now = trustedNow()
    let zone = policy.enforcementTimeZone.flatMap(TimeZone.init(identifier:))
    let modeApps = Set(policy.modePolicy?.selected(now: now, zone: zone)?.blockApps ?? [])
    let legacySchool = policy.modePolicy == nil && policy.websitePolicy?.isSchool(now: now, zone: zone) == true
    let blocked = Set(policy.apps.filter { app in
        // A temporary allowance must never defeat an explicit parent block.
        if app.blocked || modeApps.contains(app.bundleId) { return true }
        if legacySchool && ["com.roblox.RobloxPlayer", "com.roblox.RobloxPlayer.MenuBar"].contains(app.bundleId) { return true }
        if let until = policy.overrides?[app.bundleId],
           let expiration = trustedFormatter.date(from: until),
           let now = now, now < expiration { return false }
        let perAppSchedule = policy.appRules?[app.bundleId]?.schedule ?? policy.appSchedules?[app.bundleId]
        let appScheduled: Bool
        if let rule = perAppSchedule, rule.enabled {
            appScheduled = (now != nil && zone != nil) ? rule.isBlocked(at: now!, zone: zone!) : true
        } else { appScheduled = perAppSchedule == nil ? scheduleBlocked : false }
        let appQuota = policy.appQuotaStates?[app.bundleId]
        let quotaSyncValid = lastQuotaSyncUptime.map { let age = continuousUptime() - $0; return age >= 0 && age <= 180 } ?? false
        let localDay = (now != nil && zone != nil) ? {
            () -> String in
            var calendar = Calendar(identifier: .gregorian)
            calendar.timeZone = zone!
            let parts = calendar.dateComponents([.year, .month, .day], from: now!)
            return String(format: "%04d-%02d-%02d", parts.year!, parts.month!, parts.day!)
        }() : nil
        let appQuotaRequired = policy.appRules?[app.bundleId]?.minutes != nil
        let appQuotaBlocked = appQuotaRequired && (appQuota == nil ||
            appQuota!.exceeded || !appQuota!.monitoringFresh || now == nil ||
            !quotaSyncValid || localDay != appQuota!.day)
        return app.blocked || appScheduled || appQuotaBlocked ||
            (quotaBlocked && app.bundleId == policy.quota?.bundleId)
    }.map { $0.bundleId })
    policyLock.unlock()
    return blocked
}

let browserSocket = "/var/run/orbit-browser-health.sock"
let browserHealthLock = NSLock()
var browserEpoch = UUID().uuidString
var browserConfigRevision = 0
var browserHealth = "notRunning"
var browserMode: String?
var browserFailed: Set<Int32> = []
var browserVerified: [Int32: TimeInterval] = [:]
var browserGraceStarted: TimeInterval?
var browserLocked = false
var browserProfilePresent: Bool?

func healthAddress() -> sockaddr_un {
    var address = sockaddr_un()
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    address.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &address.sun_path) { buffer in
        buffer.copyBytes(from: browserSocket.utf8)
    }
    return address
}

func withHealthAddress(_ action: (UnsafePointer<sockaddr>, socklen_t) -> Int32) -> Int32 {
    var address = healthAddress()
    return withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            action($0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
}

func reportBrowserHealth(_ message: Data) {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return }
    defer { close(fd) }
    var enabled: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
    guard withHealthAddress({ connect(fd, $0, $1) }) == 0 else { return }
    _ = message.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
}

func chromeParent(of pid: Int32) -> Int32? {
    var process = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &process, size) == size else { return nil }
    let parent = Int32(process.pbi_ppid)
    var path = [CChar](repeating: 0, count: 4096)
    guard proc_pidpath(pid, &path, UInt32(path.count)) > 0,
          String(cString: path) == "/Library/PrivilegedHelperTools/orbit-agent" else { return nil }

    var code: SecCode?
    let attributes = [kSecGuestAttributePid as String: NSNumber(value: parent)] as CFDictionary
    let requirementText = #"anchor apple generic and identifier "com.google.Chrome" and certificate leaf[subject.OU] = "EQHXZ8M8AV""#
    var requirement: SecRequirement?
    guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
          SecRequirementCreateWithString(requirementText as CFString, [], &requirement) == errSecSuccess,
          let requirement, SecCodeCheckValidity(code, [], requirement) == errSecSuccess else { return nil }
    return parent
}

func startBrowserHealthListener() {
    let listener = socket(AF_UNIX, SOCK_STREAM, 0)
    guard listener >= 0 else { return }
    _ = fcntl(listener, F_SETFD, FD_CLOEXEC)
    unlink(browserSocket)
    guard withHealthAddress({ bind(listener, $0, $1) }) == 0,
          chmod(browserSocket, 0o666) == 0, listen(listener, 8) == 0 else {
        close(listener)
        log("Could not start Chrome health listener")
        return
    }
    DispatchQueue.global(qos: .utility).async {
        while true {
            let fd = accept(listener, nil, nil)
            if fd < 0 {
                Thread.sleep(forTimeInterval: 0.1)
                continue
            }
            autoreleasepool {
                defer { close(fd) }
                var pid: Int32 = 0
                var length = socklen_t(MemoryLayout<Int32>.size)
                guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0,
                      let chromePID = chromeParent(of: pid) else { return }
                var pending = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                guard Darwin.poll(&pending, 1, 250) > 0 else { return }
                var buffer = [UInt8](repeating: 0, count: 512)
                let count = Darwin.read(fd, &buffer, buffer.count)
                guard count > 0, count < buffer.count,
                      let message = try? JSONSerialization.jsonObject(with: Data(buffer.prefix(count))) as? [String: String],
                      let epoch = message["epoch"] else { return }
                browserHealthLock.lock()
                defer { browserHealthLock.unlock() }
                guard epoch == browserEpoch else { return }
                if message["status"] == "verified" {
                    browserVerified[chromePID] = ProcessInfo.processInfo.systemUptime
                    browserFailed.remove(chromePID)
                } else {
                    browserVerified.removeValue(forKey: chromePID)
                    browserFailed.insert(chromePID)
                }
            }
        }
    }
}

func refreshChromeProfile() {
    let command = Process()
    command.executableURL = URL(fileURLWithPath: "/usr/bin/profiles")
    command.arguments = ["list", "-all", "-output", "stdout-xml"]
    let output = Pipe()
    command.standardOutput = output
    command.standardError = FileHandle.nullDevice
    do { try command.run() } catch { return }
    let data = output.fileHandleForReading.readDataToEndOfFile()
    command.waitUntilExit()
    guard command.terminationStatus == 0,
          let scopes = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: [[String: Any]]]
    else { return }
    let present = scopes["_computerlevel"]?.contains {
        $0["ProfileIdentifier"] as? String == "com.side-forge.orbit.chrome.configuration"
    } ?? false
    browserHealthLock.lock()
    browserProfilePresent = present
    browserHealthLock.unlock()
}

func blockedByBrowserHealth(pid: Int32, shouldBlock: Bool) -> Bool {
    let uptime = ProcessInfo.processInfo.systemUptime
    browserHealthLock.lock()
    defer { browserHealthLock.unlock() }
    if browserProfilePresent == false {
        browserHealth = "profileMissing"
        return shouldBlock
    }
    if let receipt = browserVerified[pid], uptime - receipt <= 25 {
        browserHealth = "protected"
        return false
    }
    let started = browserGraceStarted ?? uptime
    browserGraceStarted = started
    if shouldBlock && (browserLocked || uptime - started >= 30) {
        browserLocked = true
        browserHealth = "chromeBlocked"
        return true
    }
    browserHealth = browserFailed.contains(pid) ? "rulesMismatch" : (uptime - started >= 30 ? "extensionUnavailable" : "checking")
    return false
}

func enforce(_ policy: Policy?, development: Bool = false, dryRun: Bool = false) -> String {
    var blocked = blockedAppIdentifiers(policy)
    let processRules: [(name: String, regex: NSRegularExpression)] = (policy?.apps ?? []).compactMap { app in
        guard let pattern = app.processRegex, blocked.remove(app.bundleId) != nil,
              let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        return (app.name, regex)
    }
    let watchChrome = !development && (policy?.websitePolicy != nil || policy?.modePolicy != nil)
    guard !blocked.isEmpty || !processRules.isEmpty || watchChrome else { return "" }
    var errorMessage = ""
    func stop(_ pid: Int32, identifier: String) {
        if dryRun {
            log("Would stop \(identifier) (PID \(pid))")
        } else if kill(pid, SIGKILL) == 0 {
            log("Sent SIGKILL to \(identifier) (PID \(pid))")
        } else if errno != ESRCH {
            errorMessage = "Unable to stop \(identifier) (PID \(pid)): errno \(errno)"
            log(errorMessage)
        }
    }
    let task = Process(); task.executableURL = URL(fileURLWithPath: "/bin/ps")
    task.arguments = development ? ["-U", String(getuid()), "-ww", "-o", "pid=,comm="] : ["-axww", "-o", "pid=,comm="]
    let pipe = Pipe(); task.standardOutput = pipe
    // A launch failure must release both ends immediately; this daemon has no
    // event-loop autorelease pool to eventually clean up an abandoned Pipe.
    defer {
        try? pipe.fileHandleForReading.close()
        try? pipe.fileHandleForWriting.close()
    }
    do { try task.run() } catch { return "Cannot enumerate processes" }
    try? pipe.fileHandleForWriting.close() // Only the child should retain a writer.
    let data = pipe.fileHandleForReading.readDataToEndOfFile(); task.waitUntilExit()
    guard task.terminationStatus == 0 else { return "Process enumeration failed" }
    var chromePIDs: Set<Int32> = []
    // Keep diagnostics focused on Chrome and emit each PID's first decision once;
    // enforcement runs every few seconds, so logging every miss would flood the daemon log.
    for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
        let fields = line.split(maxSplits: 1, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace })
        guard fields.count == 2, let pid = Int32(fields[0]), pid > 1, pid != getpid() else { continue }
        let processPath = String(fields[1])
        let pathRange = NSRange(processPath.startIndex..., in: processPath)
        if let match = processRules.first(where: { $0.regex.firstMatch(in: processPath, range: pathRange) != nil }) {
            stop(pid, identifier: "\(match.name) (process regex match)")
            continue
        }
        guard !blocked.isEmpty || watchChrome else { continue }
        let isChromeProcess = processPath.contains("/Google Chrome.app/")
        func traceChrome(_ reason: String) {
            guard isChromeProcess, tracedChromePIDs.insert(pid).inserted else { return }
            log("Chrome process lookup: PID \(pid): \(reason)")
        }
        var code: SecCode?
        let attrs = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
        let guestStatus = SecCodeCopyGuestWithAttributes(nil, attrs, [], &code)
        guard guestStatus == errSecSuccess, let code = code else {
            traceChrome("SecCodeCopyGuestWithAttributes failed (OSStatus \(guestStatus))")
            continue
        }
        var staticCode: SecStaticCode?
        let staticStatus = SecCodeCopyStaticCode(code, [], &staticCode)
        guard staticStatus == errSecSuccess, let staticCode = staticCode else {
            traceChrome("SecCodeCopyStaticCode failed (OSStatus \(staticStatus))")
            continue
        }
        var info: CFDictionary?
        let signingStatus = SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
        guard signingStatus == errSecSuccess, let values = info as? [String: Any],
              let identifier = values[kSecCodeInfoIdentifier as String] as? String else {
            traceChrome("SecCodeCopySigningInformation failed or returned no identifier (OSStatus \(signingStatus))")
            continue
        }
        guard blocked.contains(identifier) || (watchChrome && identifier == "com.google.Chrome") else {
            traceChrome("signing identifier was \(identifier), which does not match a blocked app")
            continue
        }
        // Validate the running code rather than trusting a process name or app path.
        let validityStatus = SecCodeCheckValidity(code, [], nil)
        guard validityStatus == errSecSuccess else {
            traceChrome("SecCodeCheckValidity failed for \(identifier) (OSStatus \(validityStatus))")
            continue
        }
        traceChrome("matched signing identifier \(identifier); attempting enforcement")
        var chromeBlocked = false
        if watchChrome && identifier == "com.google.Chrome" {
            chromePIDs.insert(pid)
            chromeBlocked = blockedByBrowserHealth(pid: pid, shouldBlock: (policy?.modePolicy?.blockOnFailure ?? policy?.websitePolicy?.blockOnFailure) == true)
        }
        guard blocked.contains(identifier) || chromeBlocked else { continue }
        stop(pid, identifier: identifier)
    }
    if watchChrome {
        browserHealthLock.lock()
        browserVerified = browserVerified.filter { chromePIDs.contains($0.key) }
        browserFailed.formIntersection(chromePIDs)
        if !chromePIDs.isEmpty && chromePIDs.allSatisfy({ browserVerified[$0] != nil }) && browserHealth == "protected" {
            browserGraceStarted = nil
        }
        if chromePIDs.isEmpty {
            browserHealth = browserProfilePresent == false ? "profileMissing" : (browserLocked ? "chromeBlocked" : "notRunning")
        }
        browserHealthLock.unlock()
    }
    return errorMessage
}

if CommandLine.arguments.contains("--check-schedule") {
    guard CommandLine.arguments.count == 4,
          let date = trustedFormatter.date(from: CommandLine.arguments[2]),
          let data = try? Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[3])),
          let policy = try? decoder.decode(Policy.self, from: data),
          (try? policy.validate()) != nil,
          let schedule = policy.schedule, let identifier = policy.enforcementTimeZone,
          let zone = TimeZone(identifier: identifier) else { exit(2) }
    print(schedule.isBlocked(at: date, zone: zone) ? "blocked" : "allowed")
    exit(0)
}
if ["--check-policy", "--check-settings", "--print-server-origin"].contains(CommandLine.arguments.dropFirst().first ?? "") {
    do {
        guard CommandLine.arguments.count == 3 else { throw Failure.invalidSettings }
        let data = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2]))
        switch CommandLine.arguments[1] {
        case "--check-policy":
            let policy = try decoder.decode(Policy.self, from: data)
            try policy.validate(); print("Valid policy, revision \(policy.revision)")
        case "--check-settings":
            try decoder.decode(Settings.self, from: data).validate(); print("Valid settings")
        case "--print-server-origin":
            let settings = try decoder.decode(Settings.self, from: data)
            try settings.validate(); print(settings.canonicalOrigin)
        default: throw Failure.invalidSettings
        }
        exit(0)
    } catch { fputs("Validation failed: \(error)\n", stderr); exit(1) }
}
let browserSnapshot = URL(fileURLWithPath: "/var/run/orbit-website-policy.json")
func writeNativeResponse(_ data: Data) throws {
    var length = UInt32(data.count).littleEndian
    try withUnsafeBytes(of: &length) { try FileHandle.standardOutput.write(contentsOf: Data($0)) }
    try FileHandle.standardOutput.write(contentsOf: data)
}

if CommandLine.arguments.dropFirst().first?.hasPrefix("chrome-extension://") == true {
    // Chrome starts this handler as the browser user. It reads only the public snapshot.
    do {
        var last: Data?
        var sentAt: TimeInterval = 0
        while true {
            let data = (try? Data(contentsOf: browserSnapshot)) ?? Data(#"{"unavailable":true}"#.utf8)
            let uptime = ProcessInfo.processInfo.systemUptime
            if data != last || uptime - sentAt >= 8 {
                try writeNativeResponse(data)
                last = data
                sentAt = uptime
            }
            Thread.sleep(forTimeInterval: 1)
            var input = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
            if Darwin.poll(&input, 1, 0) > 0 {
                guard let header = try FileHandle.standardInput.read(upToCount: 4), header.count == 4 else { break }
                let size = header.enumerated().reduce(0) { $0 | (Int($1.element) << ($1.offset * 8)) }
                guard (1...511).contains(size), let message = try FileHandle.standardInput.read(upToCount: size),
                      message.count == size else { break }
                reportBrowserHealth(message)
            }
        }
    } catch { exit(1) }
    exit(0)
}

let options: RuntimeOptions
do { options = try RuntimeOptions.parse(Array(CommandLine.arguments.dropFirst())) }
catch { fputs("Usage: orbit-agent [--dev [--enforce] [--state-dir PATH] [--poll-seconds N]]\n", stderr); exit(1) }
guard options.development || geteuid() == 0 else { fputs("Run as root using the LaunchDaemon, or use --dev.\n", stderr); exit(1) }
let root = URL(fileURLWithPath: options.stateDirectory, isDirectory: true).standardizedFileURL
let cache = root.appendingPathComponent("policy.json")
if options.development {
    guard root.path != "/Library/Application Support/Orbit" else { fputs("Development state must be separate from production.\n", stderr); exit(1) }
    log("DEVELOPMENT · \(options.dryRun ? "dry run (no apps killed)" : "enforcing for current user") · state: \(root.path)")
}
let settings: Settings
do {
    settings = try decoder.decode(Settings.self, from: Data(contentsOf: root.appendingPathComponent("settings.json")))
    try settings.validate(development: options.development)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
} catch { fputs("Invalid or missing Orbit settings.\n", stderr); exit(1) }
do { let saved = try decoder.decode(Policy.self, from: Data(contentsOf: cache)); try saved.validate(); active = saved }
catch { syncError = "No valid cached policy; initial enrollment required" }
if !options.development {
    startBrowserHealthListener()
    DispatchQueue.global(qos: .utility).async {
        while true {
            autoreleasepool { refreshChromeProfile() }
            Thread.sleep(forTimeInterval: 10)
        }
    }
}
// Networking runs separately so a slow/offline server never pauses enforcement.
DispatchQueue.global(qos: .utility).async {
    while true {
        let hasQuota = autoreleasepool {
            // Fetch separately; publish under the lock, keeping enforcement responsive.
            do {
                let requestStartedUptime = continuousUptime()
                let data = try request(settings, "/api/device/policy")
                let receivedUptime = continuousUptime()
                let next = try decoder.decode(Policy.self, from: data); try next.validate()
                policyLock.lock()
                let current = active
                policyLock.unlock()
                guard next.revision >= (current?.revision ?? 0) else { throw Failure.rollback }
                // Persistence and scanning never hold the state lock during slow I/O.
                try data.write(to: cache, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: cache.path)
                policyLock.lock()
                    // Reject malformed or stale time samples. Use a conservative
                    // anchor at receipt, never an earlier time than a previous anchor.
                    let roundTrip = receivedUptime - requestStartedUptime
                    if roundTrip >= 0, roundTrip <= 25,
                       let timestamp = next.serverTimeUTC,
                       next.enforcementTimeZone != nil && TimeZone(identifier: next.enforcementTimeZone!) != nil,
                       let parsed = trustedFormatter.date(from: timestamp),
                       let old = trustedNow(), parsed >= old.addingTimeInterval(-2) {
                        trustedTime = (max(parsed, old), receivedUptime)
                    } else if roundTrip >= 0, roundTrip <= 25,
                              (trustedTime == nil || trustedNow() == nil),
                              let timestamp = next.serverTimeUTC,
                              next.enforcementTimeZone != nil && TimeZone(identifier: next.enforcementTimeZone!) != nil,
                              let parsed = trustedFormatter.date(from: timestamp) {
                        trustedTime = (parsed, receivedUptime)
                    }
                    if next.quota?.enabled == true || (next.appRules ?? [:]).values.contains(where: { $0.minutes != nil }) {
                        lastQuotaSyncUptime = receivedUptime
                    } else {
                        lastQuotaSyncUptime = nil
                    }
                active = next; syncError = ""; policyLock.unlock()
                if options.development && next.revision != current?.revision {
                    log("Received policy revision \(next.revision)")
                }
            } catch {
                policyLock.lock(); syncError = "Policy sync failed; keeping cached rules: \(error)"; policyLock.unlock()
                if options.development { log("Sync failed (\(error)); cached policy remains active") }
            }
            policyLock.lock()
            var report: [String: Any] = ["hostname": ProcessInfo.processInfo.hostName, "revision": active?.revision ?? 0, "agentVersion": options.development ? (options.dryRun ? "0.2.0-dev-dry-run" : "0.2.0-dev-enforce") : daemonVersion, "lastError": String([syncError, enforcementError].filter { !$0.isEmpty }.joined(separator: "; ").prefix(500))]
            let reportedPolicy = active
            let usesCustomModes = reportedPolicy?.modePolicy != nil
            policyLock.unlock()
            if !options.development {
                browserHealthLock.lock()
                report["browserHealth"] = browserHealth
                if browserHealth == "protected", let browserMode {
                    report["browserMode"] = browserMode
                    report["browserRevision"] = browserConfigRevision
                    if usesCustomModes { report["browserModeVersion"] = 1 }
                }
                browserHealthLock.unlock()
            }
            do {
                var body = try JSONSerialization.data(withJSONObject: report)
                if let reportedPolicy, reportedPolicy.supportsReportedPolicy == true,
                   let encoded = try? JSONEncoder().encode(reportedPolicy),
                   var snapshot = (try? JSONSerialization.jsonObject(with: encoded)) as? [String: Any] {
                    snapshot.removeValue(forKey: "supportsReportedPolicy")
                    report["reportedPolicy"] = snapshot
                    if let expanded = try? JSONSerialization.data(withJSONObject: report), expanded.count <= 65_536 {
                        body = expanded
                    }
                }
                _ = try request(settings, "/api/device/status", body: body)
                if !options.development {
                    let receipt: [String: Any] = ["pid": getpid(), "version": daemonVersion, "at": Date().timeIntervalSince1970]
                    try JSONSerialization.data(withJSONObject: receipt).write(to: root.appendingPathComponent("health.json"), options: .atomic)
                }
            } catch { }
            policyLock.lock()
            let hasQuota = active?.quota?.enabled == true || (active?.appRules ?? [:]).values.contains(where: { $0.minutes != nil })
            policyLock.unlock()
            return hasQuota
        }
        Thread.sleep(forTimeInterval: options.development ? options.pollSeconds : (hasQuota ? 30 : options.pollSeconds))
    }
}
var lastBrowserSnapshot: Data?
while true {
    autoreleasepool {
        policyLock.lock()
        let snapshot = active
        let now = trustedNow()
        policyLock.unlock()
        if let snapshot, !options.development {
            browserHealthLock.lock()
            if snapshot.revision != browserConfigRevision {
                browserConfigRevision = snapshot.revision
                browserLocked = false
                browserGraceStarted = nil
            }
            browserHealthLock.unlock()
            let payload = snapshot.chromePolicy(now: now)
            do {
                let encoded = try JSONSerialization.data(withJSONObject: payload, options: .sortedKeys)
                if encoded != lastBrowserSnapshot {
                    browserHealthLock.lock()
                    browserEpoch = UUID().uuidString
                    browserVerified.removeAll()
                    browserFailed.removeAll()
                    browserMode = payload["mode"] as? String
                    if browserHealth == "protected" { browserHealth = "checking" }
                    browserGraceStarted = nil
                    var published = payload
                    published["epoch"] = browserEpoch
                    browserHealthLock.unlock()
                    try JSONSerialization.data(withJSONObject: published, options: .sortedKeys).write(to: browserSnapshot, options: .atomic)
                    try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: browserSnapshot.path)
                    lastBrowserSnapshot = encoded
                }
            } catch {
                log("Could not publish Chrome policy: \(error)")
            }
        }
        let error = enforce(snapshot, development: options.development, dryRun: options.dryRun)
        policyLock.lock(); enforcementError = error; policyLock.unlock()
    }
    Thread.sleep(forTimeInterval: 2)
}
