// calendar-gate helper: a Touch ID gate between an AI agent and an iCloud calendar.
//
// The CalDAV password (an Apple app-specific password) is sealed with a key in this Mac's Secure
// Enclave. Only a Touch ID confirmation (or the login password) opens it, and only inside this
// process. calendar_gate.py declares one step; this helper builds the Touch ID prompt from that
// step and, after the touch, sends the CalDAV requests itself. Reading is open during a session.
// The only write is the one the prompt named: one new event, built here from the declared fields
// (add), or the deletion of one event this tool wrote, after its UID, title, start and calendar
// are checked (delete). Any other request ends the session. Every prompt names the Apple ID, so a
// swapped key shows up in the prompt.
//
// Files: ~/Library/Application Support/calendar-gate/enclave.key  opaque, usable only on this Mac
//        ~/Library/Application Support/calendar-gate/sealed.json  Apple ID in clear, password in an
//                                                                AES-GCM box (ECIES with the enclave key)
//
//   calendar-gate check            Touch ID, Secure Enclave, sealed key and its Apple ID (no prompt)
//   calendar-gate seal             asks for Apple ID and password on the terminal and seals them
//   calendar-gate session STEP     Touch ID prompt for STEP, then one JSON request per stdin line
//                                  and one JSON answer per stdout line
//
// STEP is JSON: {"do":"calendars"}, {"do":"list","from":"2026-10-01","to":"2026-10-14"},
//   {"do":"add","calendar":"Private","title":"...","start":"20261005T090000Z","end":"20261005T093000Z",
//   "all_day":false,"location":"...","url":"...","notes":"..."} (all day: "start":"20261005",
//   "end":"20261006", end exclusive) or
//   {"do":"delete","uid":"calendar-gate-<32 hex>","title":"...","calendar":"Private",
//   "start":"20261005T090000Z","all_day":false}.
// Requests: {"method":"PROPFIND|REPORT|GET","url":...,"headers":{"Depth":...,"Content-Type":...},
//   "body":...}, {"op":"create","calendar":<collection url>} (add, once) or
//   {"op":"delete","url":<event url>} (delete, once).
// Answers: {"status":...,"body":<base64>,"location":...,"etag":...}, for create also "uid" and
//   "url"; or {"error":...}. The first line of a session is {"ready":true}.
// Exit codes: 1 not confirmed, 2 usage or internal error, 3 no answer within 120 seconds,
//   4 no sealed key, 5 request refused, 6 step refused before the prompt.
//
// macOS shows the prompt as "<program> is trying to <reason>." in the system language. The
// reasons exist in English, German and Dutch; other languages get English. Times in the prompt
// are in the Mac's own time zone from /etc/localtime; the TZ variable does not count.
// Limit: a program that runs as the same user can change this file or the built helper, load the
// enclave key with its own code and show a prompt of its own. The gate protects against an agent
// that uses the tool as offered, not against one that rewrites it.
//
// calendar_gate.py compiles this on demand into ~/Library/Caches/calendar-gate/ and signs it with
// the hardened runtime. Built with -D CALENDAR_GATE_SELFTEST it skips Touch ID, takes the key from
// CALENDAR_GATE_SELFTEST_PAYLOAD, the prompt language from CALENDAR_GATE_SELFTEST_LANG and the
// time zone from CALENDAR_GATE_SELFTEST_ZONE, keeps its files in a temporary folder and also talks
// to http://127.0.0.1 and http://localhost; only test_calendar_gate.py builds it that way.

import CryptoKit
import Darwin
import Foundation
import LocalAuthentication

/// The user's home from the account database, so that environment variables cannot move it.
func realHome() -> URL {
    if let entry = getpwuid(getuid()), let home = entry.pointee.pw_dir {
        return URL(fileURLWithPath: String(cString: home), isDirectory: true)
    }
    return FileManager.default.homeDirectoryForCurrentUser
}

#if CALENDAR_GATE_SELFTEST
let dir = FileManager.default.temporaryDirectory.appendingPathComponent("calendar-gate-selftest", isDirectory: true)
#else
let dir = realHome().appendingPathComponent("Library/Application Support/calendar-gate", isDirectory: true)
#endif
let keyFile = dir.appendingPathComponent("enclave.key")
let sealedFile = dir.appendingPathComponent("sealed.json")
let info = Data("calendar-gate v1".utf8)
let uidPrefix = "calendar-gate-"
let usage = "usage: calendar-gate check | seal | session STEP-JSON"

final class Box<T>: @unchecked Sendable {
    var value: T
    init(_ value: T) { self.value = value }
}

func fail(_ message: String, _ code: Int32) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(code)
}

func boxKey(_ secret: SharedSecret, _ ephemeral: P256.KeyAgreement.PublicKey,
            _ enclave: P256.KeyAgreement.PublicKey) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(using: SHA256.self,
                                   salt: ephemeral.x963Representation + enclave.x963Representation,
                                   sharedInfo: info, outputByteCount: 32)
}

func writePrivate(_ data: Data, to url: URL) throws {
    try data.write(to: url, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
}

// MARK: - The sealed key

struct Sealed {
    let account: String
    let blob: Data
    let ephemeral: Data
    let box: Data
}

func loadSealed() -> Sealed? {
    guard let blob = try? Data(contentsOf: keyFile), let raw = try? Data(contentsOf: sealedFile),
          let json = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
          let account = json["account"] as? String, !account.isEmpty,
          let eph = (json["ephemeral"] as? String).flatMap({ Data(base64Encoded: $0) }),
          let box = (json["box"] as? String).flatMap({ Data(base64Encoded: $0) }) else { return nil }
    return Sealed(account: account, blob: blob, ephemeral: eph, box: box)
}

/// Opens the sealed key after the user's touch and exits unless the user confirms.
func unlock(_ sealed: Sealed, reason: String) -> Data {
    let context = LAContext()
    context.localizedReason = reason
    let answered = DispatchSemaphore(value: 0)
    let result = Box<Result<Data, Error>>(.failure(CocoaError(.userCancelled)))
    DispatchQueue.global().async {
        result.value = Result {
            let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: sealed.blob, authenticationContext: context)
            let ephemeral = try P256.KeyAgreement.PublicKey(x963Representation: sealed.ephemeral)
            let secret = try enclave.sharedSecretFromKeyAgreement(with: ephemeral)  // Touch ID happens here
            return try AES.GCM.open(AES.GCM.SealedBox(combined: sealed.box),
                                    using: boxKey(secret, ephemeral, enclave.publicKey))
        }
        answered.signal()
    }
    if answered.wait(timeout: .now() + 120) == .timedOut {
        context.invalidate()
        fail("no answer within 120 seconds", 3)
    }
    switch result.value {
    case .success(let payload):
        return payload
    case .failure(let error):
        fail("not confirmed: \(error.localizedDescription)", 1)
    }
}

/// Reads one line from the terminal itself, never from a pipe.
func ask(_ prompt: String, hidden: Bool) -> String {
    var buffer = [CChar](repeating: 0, count: 1024)
    guard readpassphrase(prompt, &buffer, buffer.count, hidden ? RPP_REQUIRE_TTY : RPP_REQUIRE_TTY | RPP_ECHO_ON) != nil else {
        fail("seal needs a terminal: run it yourself in Terminal", 2)
    }
    let text = String(cString: buffer).trimmingCharacters(in: .whitespacesAndNewlines)
    buffer.withUnsafeMutableBufferPointer { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
    return text
}

// MARK: - The declared step and its prompt

struct Words {
    let days: [String]    // Calendar weekday 1 is Sunday
    let months: [String]
    let dayFormat: String // %1$@ weekday, %2$ld day, %3$@ month
    let calendars, look, add, delete, through, until, allDay, extras: String
    let notes, location, link: String
}

// The Apple ID comes first in every reason: %1$@.
let wordsByLanguage: [String: Words] = [
    "en": Words(days: ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"],
                months: ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
                dayFormat: "%1$@ %2$ld %3$@", calendars: "use %1$@ to look at your calendars",
                look: "use %1$@ to look at your calendar: %2$@",
                add: "use %1$@ to add an event to %2$@: %3$@, %4$@%5$@",
                delete: "use %1$@ to delete an event from %2$@: %3$@, %4$@",
                through: "to", until: "to", allDay: "all day", extras: " (+ %@)",
                notes: "notes", location: "location", link: "link"),
    "de": Words(days: ["So", "Mo", "Di", "Mi", "Do", "Fr", "Sa"],
                months: ["Jan", "Feb", "Mär", "Apr", "Mai", "Jun", "Jul", "Aug", "Sep", "Okt", "Nov", "Dez"],
                dayFormat: "%1$@ %2$ld. %3$@", calendars: "mit %1$@ die Kalender anzusehen",
                look: "mit %1$@ den Kalender anzusehen: %2$@",
                add: "mit %1$@ einen Termin in %2$@ einzutragen: %3$@, %4$@%5$@",
                delete: "mit %1$@ einen Termin aus %2$@ zu löschen: %3$@, %4$@",
                through: "bis", until: "bis", allDay: "ganztägig", extras: " (+ %@)",
                notes: "Notiz", location: "Ort", link: "Link"),
    "nl": Words(days: ["zo", "ma", "di", "wo", "do", "vr", "za"],
                months: ["jan", "feb", "mrt", "apr", "mei", "jun", "jul", "aug", "sep", "okt", "nov", "dec"],
                dayFormat: "%1$@ %2$ld %3$@", calendars: "met %1$@ je agenda's te bekijken",
                look: "met %1$@ je agenda te bekijken: %2$@",
                add: "met %1$@ een afspraak in %2$@ te zetten: %3$@, %4$@%5$@",
                delete: "met %1$@ een afspraak uit %2$@ te verwijderen: %3$@, %4$@",
                through: "t/m", until: "tot", allDay: "hele dag", extras: " (+ %@)",
                notes: "notitie", location: "locatie", link: "link"),
]

let language: String = {
    #if CALENDAR_GATE_SELFTEST
    if let forced = ProcessInfo.processInfo.environment["CALENDAR_GATE_SELFTEST_LANG"] { return forced }
    #endif
    let first = (Locale.preferredLanguages.first ?? "en").lowercased()
    return ["de", "nl"].first(where: { first.hasPrefix($0) }) ?? "en"
}()
let words = wordsByLanguage[language] ?? wordsByLanguage["en"]!

/// The Mac's own time zone from the /etc/localtime link (one level), never from TZ or TZFILE.
func systemZone() -> TimeZone? {
    #if CALENDAR_GATE_SELFTEST
    if let forced = ProcessInfo.processInfo.environment["CALENDAR_GATE_SELFTEST_ZONE"] {
        return TimeZone(identifier: forced)
    }
    #endif
    guard let target = try? FileManager.default.destinationOfSymbolicLink(atPath: "/etc/localtime"),
          let range = target.range(of: "zoneinfo[^/]*/", options: .regularExpression) else { return nil }
    return TimeZone(identifier: String(target[range.upperBound...]))
}

func posix(_ format: String) -> DateFormatter {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(identifier: "UTC")
    formatter.dateFormat = format
    return formatter
}

let utcStamp = posix("yyyyMMdd'T'HHmmss'Z'")
let dayStamp = posix("yyyyMMdd")
let isoDay = posix("yyyy-MM-dd")

func gregorian(_ zone: TimeZone) -> Calendar {
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = zone
    return calendar
}

let zone = systemZone()
let local = gregorian(zone ?? TimeZone(identifier: "UTC")!)  // parseStep refuses to go on without a zone
let dateOnly = gregorian(TimeZone(identifier: "UTC")!)       // all-day values carry no zone

func day(_ date: Date, _ calendar: Calendar) -> String {
    let c = calendar.dateComponents([.year, .month, .day, .weekday], from: date)
    let text = String(format: words.dayFormat, words.days[c.weekday! - 1], c.day!, words.months[c.month! - 1])
    return c.year! != local.component(.year, from: Date()) ? "\(text) \(c.year!)" : text
}

func clock(_ date: Date) -> String {
    String(format: "%02ld:%02ld", local.component(.hour, from: date), local.component(.minute, from: date))
}

/// A date given in exactly this format, nothing looser.
func stamp(_ value: Any?, _ format: DateFormatter) -> Date? {
    guard let text = value as? String, let date = format.date(from: text),
          format.string(from: date) == text else { return nil }
    return date
}

/// Scalars that look like nothing, so a title could seem empty or shorter than it is.
let blankLooking: Set<UInt32> = [0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800]

/// Text for the prompt and the event: no control, format, separator, private or unassigned
/// characters (the joiner inside emoji excepted), at most three combining marks per character,
/// and something visible.
func field(_ value: Any?, _ name: String, max: Int, required: Bool = false, multiline: Bool = false) -> String {
    if value == nil || value is NSNull {
        if required { fail("refused before the prompt: \(name) is missing", 6) }
        return ""
    }
    guard let raw = value as? String else { fail("refused before the prompt: \(name) must be text", 6) }
    let text = raw.replacingOccurrences(of: "\r\n", with: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
    var visible = false
    for character in text {
        var marks = 0
        for scalar in character.unicodeScalars {
            let category = scalar.properties.generalCategory
            switch category {
            case .control where multiline && (scalar == "\n" || scalar == "\t"):
                break
            case .control, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned, .surrogate:
                fail("refused before the prompt: \(name) contains control or invisible characters", 6)
            case .format where scalar.value != 0x200D:
                fail("refused before the prompt: \(name) contains control or invisible characters", 6)
            case .nonspacingMark, .enclosingMark:
                marks += 1
            default:
                break
            }
            if blankLooking.contains(scalar.value) {
                fail("refused before the prompt: \(name) contains characters that look empty", 6)
            }
            if !scalar.properties.isWhitespace && scalar.value != 0x200D
                && category != .nonspacingMark && category != .enclosingMark {
                visible = true
            }
        }
        if marks > 3 { fail("refused before the prompt: \(name) stacks too many marks on one letter", 6) }
    }
    if required && !visible { fail("refused before the prompt: \(name) is empty", 6) }
    if text.count > max { fail("refused before the prompt: \(name) is longer than \(max) characters", 6) }
    return text
}

func link(_ value: Any?) -> String {
    let text = field(value, "url", max: 2000)
    guard !text.isEmpty else { return text }
    guard !text.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) }),
          let url = URL(string: text), let scheme = url.scheme?.lowercased(), ["http", "https"].contains(scheme),
          let host = url.host, !host.isEmpty else {
        fail("refused before the prompt: url must be an http or https address", 6)
    }
    return text
}

struct Step {
    var kind = ""
    var calendar = "", title = "", uid = "", location = "", url = "", notes = ""
    var allDay = false
    var start = Date(), end = Date()
    var reason = ""  // without the Apple ID, see prompt()
}

func when(_ s: Step) -> String {
    if s.allDay {
        let last = dateOnly.date(byAdding: .day, value: -1, to: s.end)!
        return day(s.start, dateOnly) + (last > s.start ? " \(words.through) \(day(last, dateOnly))" : "")
            + ", \(words.allDay)"
    }
    if local.isDate(s.start, inSameDayAs: s.end) {
        return "\(day(s.start, local)) \(clock(s.start))-\(clock(s.end))"
    }
    return "\(day(s.start, local)) \(clock(s.start)) \(words.until) \(day(s.end, local)) \(clock(s.end))"
}

func whenStart(_ s: Step) -> String {
    s.allDay ? "\(day(s.start, dateOnly)), \(words.allDay)" : "\(day(s.start, local)) \(clock(s.start))"
}

func parseStep(_ json: String) -> Step {
    guard zone != nil else {
        fail("refused before the prompt: cannot tell this Mac's time zone from /etc/localtime", 6)
    }
    guard let object = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any],
          let kind = object["do"] as? String else {
        fail("refused before the prompt: the step must be JSON with \"do\"", 6)
    }
    var s = Step()
    s.kind = kind
    switch kind {
    case "calendars", "list":
        if kind == "list" {
            guard let first = stamp(object["from"], isoDay), let last = stamp(object["to"], isoDay), last >= first else {
                fail("refused before the prompt: list needs \"from\" and \"to\" as yyyy-MM-dd", 6)
            }
            s.reason = day(first, dateOnly) + (last > first ? " \(words.through) \(day(last, dateOnly))" : "")
        }
    case "add":
        s.calendar = field(object["calendar"], "calendar", max: 100, required: true)
        s.title = field(object["title"], "title", max: 120, required: true)
        s.location = field(object["location"], "location", max: 500)
        s.notes = field(object["notes"], "notes", max: 5000, multiline: true)
        s.url = link(object["url"])
        s.allDay = object["all_day"] as? Bool ?? false
        let format = s.allDay ? dayStamp : utcStamp
        guard let start = stamp(object["start"], format), let end = stamp(object["end"], format), end > start else {
            fail("refused before the prompt: start and end must be UTC stamps (yyyyMMdd for all day), end after start", 6)
        }
        s.start = start
        s.end = end
    case "delete":
        s.uid = object["uid"] as? String ?? ""
        guard s.uid.range(of: "^\(uidPrefix)[0-9a-f]{32}$", options: .regularExpression) != nil else {
            fail("refused before the prompt: only events this tool wrote (uid \(uidPrefix)<32 hex>) can be deleted", 6)
        }
        s.calendar = field(object["calendar"], "calendar", max: 100, required: true)
        s.title = field(object["title"], "title", max: 120, required: true)
        s.allDay = object["all_day"] as? Bool ?? false
        guard let start = stamp(object["start"], s.allDay ? dayStamp : utcStamp) else {
            fail("refused before the prompt: delete needs the event's start as a UTC stamp (yyyyMMdd for all day)", 6)
        }
        s.start = start
    default:
        fail("refused before the prompt: unknown step \(kind)", 6)
    }
    return s
}

/// The full prompt text for the Apple ID that will be used.
func prompt(_ s: Step, account: String) -> String {
    switch s.kind {
    case "calendars":
        return String(format: words.calendars, account)
    case "list":
        return String(format: words.look, account, s.reason)
    case "add":
        let parts = [(s.notes, words.notes), (s.location, words.location), (s.url, words.link)]
            .filter { !$0.0.isEmpty }.map { $0.1 }
        let extras = parts.isEmpty ? "" : String(format: words.extras, parts.joined(separator: ", "))
        return String(format: words.add, account, s.calendar, when(s), s.title, extras)
    default:
        return String(format: words.delete, account, s.calendar, whenStart(s), s.title)
    }
}

// MARK: - iCalendar

func escapeText(_ text: String) -> String {
    text.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: ";", with: "\\;")
        .replacingOccurrences(of: ",", with: "\\,").replacingOccurrences(of: "\n", with: "\\n")
}

func unescapeText(_ text: String) -> String {
    var out = "", escaped = false
    for ch in text {
        if escaped {
            out.append(ch == "n" || ch == "N" ? "\n" : ch)
            escaped = false
        } else if ch == "\\" {
            escaped = true
        } else {
            out.append(ch)
        }
    }
    return out
}

/// RFC 5545: at most 75 octets per line, never splitting a UTF-8 sequence.
func fold(_ line: String) -> String {
    var parts: [String] = [], current = "", used = 0, limit = 75
    for scalar in line.unicodeScalars {
        let size = String(scalar).utf8.count
        if used + size > limit {
            parts.append(current)
            current = ""
            used = 0
            limit = 74  // continuation lines start with a space
        }
        current.unicodeScalars.append(scalar)
        used += size
    }
    parts.append(current)
    return parts.joined(separator: "\r\n ")
}

func eventData(_ s: Step, uid: String) -> Data {
    let now = utcStamp.string(from: Date())
    var lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//calendar-gate//EN", "CALSCALE:GREGORIAN",
                 "BEGIN:VEVENT", "UID:\(uid)", "DTSTAMP:\(now)", "CREATED:\(now)"]
    if s.allDay {
        lines += ["DTSTART;VALUE=DATE:\(dayStamp.string(from: s.start))",
                  "DTEND;VALUE=DATE:\(dayStamp.string(from: s.end))", "TRANSP:TRANSPARENT"]
    } else {
        // UTC needs no VTIMEZONE block; every device shows its local time anyway
        lines += ["DTSTART:\(utcStamp.string(from: s.start))", "DTEND:\(utcStamp.string(from: s.end))"]
    }
    lines.append("SUMMARY:\(escapeText(s.title))")
    if !s.location.isEmpty { lines.append("LOCATION:\(escapeText(s.location))") }
    if !s.url.isEmpty { lines.append("URL:\(s.url)") }
    if !s.notes.isEmpty { lines.append("DESCRIPTION:\(escapeText(s.notes))") }
    // Deliberately no ORGANIZER/ATTENDEE (iCloud would mail invitations) and no VALARM
    // (in shared calendars alarms are per person; one set by this account would not reach you).
    lines += ["END:VEVENT", "END:VCALENDAR"]
    return Data((lines.map(fold).joined(separator: "\r\n") + "\r\n").utf8)
}

/// Unfolded content lines as (name, value), compared scalar by scalar so that a continuation line
/// may start with a combining mark.
func contentLines(_ text: String) -> [(name: String, value: String)] {
    let unfolded = text.replacingOccurrences(of: "\r\n", with: "\n", options: .literal)
        .replacingOccurrences(of: "\r", with: "\n", options: .literal)
        .replacingOccurrences(of: "\n ", with: "", options: .literal)
        .replacingOccurrences(of: "\n\t", with: "", options: .literal)
    var out: [(name: String, value: String)] = []
    for line in unfolded.components(separatedBy: "\n") where !line.isEmpty {
        var quoted = false
        guard let colon = line.firstIndex(where: { ch in
            if ch == "\"" { quoted.toggle() }
            return ch == ":" && !quoted
        }) else { continue }
        let name = (line[..<colon].split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)
            .first.map(String.init) ?? "").uppercased()
        out.append((name, String(line[line.index(after: colon)...])))
    }
    return out
}

/// Top-level properties of the first VEVENT, first occurrence of each.
func eventProperties(_ lines: [(name: String, value: String)]) -> [String: String] {
    var props: [String: String] = [:], inside = false, nested = 0
    for (name, value) in lines {
        if name == "BEGIN" {
            if !inside && value == "VEVENT" { inside = true } else if inside { nested += 1 }
        } else if name == "END" {
            if inside && nested > 0 { nested -= 1 } else if inside && value == "VEVENT" { break }
        } else if inside && nested == 0 && props[name] == nil {
            props[name] = value
        }
    }
    return props
}

// MARK: - CalDAV

/// Only iCloud's CalDAV hosts over https: the password goes nowhere else.
func allowed(_ url: URL) -> Bool {
    guard url.user == nil, url.password == nil, let host = url.host?.lowercased(),
          let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
          parts.percentEncodedHost?.lowercased() == host else { return false }
    #if CALENDAR_GATE_SELFTEST
    if url.scheme == "http" && (host == "127.0.0.1" || host == "localhost") { return true }
    #endif
    guard url.scheme == "https", url.port == nil || url.port == 443 else { return false }
    return host == "caldav.icloud.com"
        || host.range(of: "^p[0-9]{1,3}-caldav\\.icloud\\.com$", options: .regularExpression) != nil
}

final class NoRedirects: NSObject, URLSessionTaskDelegate {
    // calendar_gate.py follows redirects itself, so every hop passes allowed() again
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

let net: URLSession = {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 20
    config.httpShouldSetCookies = false
    config.httpCookieAcceptPolicy = .never
    config.urlCache = nil
    config.requestCachePolicy = .reloadIgnoringLocalCacheData
    return URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
}()

struct Reply {
    let status: Int
    let body: Data
    let headers: [String: String]
}

func send(_ method: String, _ url: URL, _ headers: [String: String], _ body: Data?,
          _ auth: String) -> Result<Reply, Error> {
    var request = URLRequest(url: url)
    request.httpMethod = method
    for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
    request.setValue(auth, forHTTPHeaderField: "Authorization")
    request.httpBody = body
    let done = DispatchSemaphore(value: 0)
    let out = Box<Result<Reply, Error>>(.failure(URLError(.unknown)))
    net.dataTask(with: request) { data, response, error in
        if let error {
            out.value = .failure(error)
        } else if let http = response as? HTTPURLResponse {
            var names: [String: String] = [:]
            for (key, value) in http.allHeaderFields {
                if let key = key as? String, let value = value as? String { names[key.lowercased()] = value }
            }
            out.value = .success(Reply(status: http.statusCode, body: data ?? Data(), headers: names))
        }
        done.signal()
    }.resume()
    done.wait()
    return out.value
}

let xmlType = "application/xml; charset=\"utf-8\""
let nameQuery = "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:propfind xmlns:d=\"DAV:\"><d:prop>"
    + "<d:displayname/><d:resourcetype/></d:prop></d:propfind>"

/// Calendar collections in a PROPFIND answer: (name, is a calendar). Answers with a DOCTYPE are
/// refused, and external entities are never loaded.
func collections(_ data: Data) -> [(name: String, calendar: Bool)]? {
    if String(decoding: data, as: UTF8.self).range(of: "<!DOCTYPE", options: .caseInsensitive) != nil { return nil }
    guard let doc = try? XMLDocument(data: data, options: [.nodeLoadExternalEntitiesNever]),
          let responses = try? doc.nodes(forXPath: "//*[local-name()='response']") else { return nil }
    return responses.map { node in
        let name = (try? node.nodes(forXPath: ".//*[local-name()='displayname']"))?.first?.stringValue ?? ""
        let marks = (try? node.nodes(forXPath: ".//*[local-name()='resourcetype']/*[local-name()='calendar']")) ?? []
        return (name.trimmingCharacters(in: .whitespacesAndNewlines), !marks.isEmpty)
    }
}

func same(_ a: String, _ b: String) -> Bool {
    a.compare(b, options: [.caseInsensitive]) == .orderedSame
}

// MARK: - Session

func answer(_ object: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: object) else { fail("could not encode an answer", 2) }
    FileHandle.standardOutput.write(data + Data("\n".utf8))
}

func refuse(_ why: String) -> Never {
    answer(["error": "refused: " + why])
    fail("refused: " + why, 5)
}

func forward(_ result: Result<Reply, Error>, _ extra: [String: Any] = [:]) {
    switch result {
    case .failure(let error):
        answer(["error": "no connection to iCloud: \(error.localizedDescription)"])
    case .success(let reply):
        var object: [String: Any] = ["status": reply.status, "body": reply.body.base64EncodedString()]
        if let location = reply.headers["location"] { object["location"] = location }
        if let etag = reply.headers["etag"] { object["etag"] = etag }
        object.merge(extra) { _, new in new }
        answer(object)
    }
}

/// True when `collection` is the only calendar called `name` in its calendar home.
func onlyCalendarNamed(_ name: String, _ collection: URL, _ auth: String) -> Bool {
    guard case .success(let own) = send("PROPFIND", collection, ["Depth": "0", "Content-Type": xmlType],
                                        Data(nameQuery.utf8), auth),
          own.status == 207, let found = collections(own.body)?.first, found.calendar, same(found.name, name) else {
        return false
    }
    let home = collection.deletingLastPathComponent()
    guard allowed(home),
          case .success(let all) = send("PROPFIND", home, ["Depth": "1", "Content-Type": xmlType],
                                        Data(nameQuery.utf8), auth),
          all.status == 207, let siblings = collections(all.body) else { return false }
    return siblings.filter { $0.calendar && same($0.name, name) }.count == 1
}

func session(_ step: Step) -> Never {
    #if CALENDAR_GATE_SELFTEST
    guard let payload = ProcessInfo.processInfo.environment["CALENDAR_GATE_SELFTEST_PAYLOAD"],
          let test = (try? JSONSerialization.jsonObject(with: Data(payload.utf8))) as? [String: Any],
          let account = test["apple_id"] as? String else { fail("no sealed key on this Mac", 4) }
    let reason = prompt(step, account: account)
    let key = Data(payload.utf8)
    #else
    guard let sealed = loadSealed() else { fail("no sealed key on this Mac", 4) }
    let account = sealed.account
    let reason = prompt(step, account: account)
    let key = unlock(sealed, reason: reason)
    #endif
    guard let creds = (try? JSONSerialization.jsonObject(with: key)) as? [String: Any],
          let user = creds["apple_id"] as? String, let password = creds["password"] as? String else {
        fail("the sealed key has an unknown format", 2)
    }
    guard user == account else { fail("the sealed key belongs to another Apple ID than its label says", 2) }
    let auth = "Basic " + Data("\(user):\(password)".utf8).base64EncodedString()
    var ready: [String: Any] = ["ready": true, "account": account]
    #if CALENDAR_GATE_SELFTEST
    ready["prompt"] = reason
    #endif
    answer(ready)

    var wrote = false
    while let line = readLine() {
        if line.trimmingCharacters(in: .whitespaces).isEmpty { continue }
        guard let request = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any] else {
            refuse("a request must be a JSON object")
        }
        switch request["op"] as? String ?? "request" {
        case "request":
            let method = (request["method"] as? String ?? "").uppercased()
            guard ["PROPFIND", "REPORT", "GET"].contains(method) else {
                refuse("\(method) is not allowed; a write goes only through the step the prompt named")
            }
            guard let url = (request["url"] as? String).flatMap(URL.init(string:)), allowed(url) else {
                refuse("not an iCloud CalDAV address")
            }
            var headers: [String: String] = [:]
            for (name, value) in request["headers"] as? [String: Any] ?? [:] {
                guard ["depth", "content-type"].contains(name.lowercased()), let value = value as? String,
                      !value.contains("\r"), !value.contains("\n") else { continue }
                headers[name] = value
            }
            forward(send(method, url, headers, (request["body"] as? String).map { Data($0.utf8) }, auth))

        case "create":
            guard step.kind == "add" else { refuse("this touch was for \(step.kind), not for a new event") }
            guard !wrote else { refuse("one touch allows one write") }
            wrote = true
            guard let home = (request["calendar"] as? String).flatMap(URL.init(string:)), allowed(home) else {
                refuse("not an iCloud CalDAV address")
            }
            // The prompt named the calendar: write only into the one calendar of that name.
            guard onlyCalendarNamed(step.calendar, home, auth) else {
                refuse("this address is not the one calendar called \(step.calendar)")
            }
            let uid = uidPrefix + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            let base = home.absoluteString.hasSuffix("/") ? home.absoluteString : home.absoluteString + "/"
            guard let target = URL(string: base + uid + ".ics") else { refuse("not a calendar address") }
            forward(send("PUT", target, ["Content-Type": "text/calendar; charset=utf-8", "If-None-Match": "*"],
                         eventData(step, uid: uid), auth),
                    ["uid": uid, "url": target.absoluteString])

        case "delete":
            guard step.kind == "delete" else { refuse("this touch was for \(step.kind), not for deleting") }
            guard !wrote else { refuse("one touch allows one write") }
            wrote = true
            guard let target = (request["url"] as? String).flatMap(URL.init(string:)), allowed(target),
                  target.lastPathComponent == step.uid + ".ics" else {
                refuse("this address is not the event \(step.uid)")
            }
            // The prompt named calendar, start and title: delete only if the event still matches.
            guard onlyCalendarNamed(step.calendar, target.deletingLastPathComponent(), auth) else {
                refuse("the event is not in the calendar \(step.calendar)")
            }
            guard case .success(let current) = send("GET", target, [:], nil, auth), current.status == 200 else {
                refuse("could not read the event before deleting it")
            }
            let lines = contentLines(String(decoding: current.body, as: UTF8.self))
            if lines.contains(where: { $0.name == "ATTENDEE" || $0.name == "ORGANIZER" }) {
                refuse("the event has attendees; deleting it could mail them, so change it in Calendar yourself")
            }
            let props = eventProperties(lines)
            let title = unescapeText(props["SUMMARY"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let start = (props["DTSTART"] ?? "").trimmingCharacters(in: .whitespaces)
            let expected = step.allDay ? dayStamp.string(from: step.start) : utcStamp.string(from: step.start)
            guard props["UID"]?.trimmingCharacters(in: .whitespaces) == step.uid, same(title, step.title),
                  start == expected else {
                refuse("the event is not \"\(step.title)\" at the start the prompt showed")
            }
            var headers: [String: String] = [:]
            if let etag = current.headers["etag"] { headers["If-Match"] = etag }
            forward(send("DELETE", target, headers, nil, auth))

        default:
            refuse("unknown request")
        }
    }
    exit(0)
}

// MARK: - Commands

let args = Array(CommandLine.arguments.dropFirst())
switch args.first {
case "check":
    let context = LAContext()
    var error: NSError?
    let canAsk = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
    let sealed = loadSealed()
    print("touchid=\(context.biometryType == .touchID) prompt=\(canAsk) enclave=\(SecureEnclave.isAvailable) "
          + "sealed=\(sealed != nil) account=\(sealed?.account ?? "none") zone=\(zone?.identifier ?? "unknown")")
    exit(canAsk && SecureEnclave.isAvailable && sealed != nil && zone != nil ? 0 : 2)

case "seal":
    guard args.count == 1 else { fail(usage, 2) }
    let account = ask("Apple ID: ", hidden: false)
    let password = ask("App-specific password (hidden): ", hidden: true)
    guard !account.isEmpty, !password.isEmpty, account.count <= 254,
          !account.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
        fail("nothing sealed: Apple ID or password missing", 2)
    }
    guard let payload = try? JSONSerialization.data(withJSONObject: ["apple_id": account, "password": password]),
          let access = SecAccessControlCreateWithFlags(
              nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil) else {
        fail("could not prepare the seal", 2)
    }
    do {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: enclave.publicKey)
        let box = try AES.GCM.seal(payload, using: boxKey(secret, ephemeral.publicKey, enclave.publicKey))
        let sealed: [String: Any] = ["v": 2, "account": account,
                                     "ephemeral": ephemeral.publicKey.x963Representation.base64EncodedString(),
                                     "box": box.combined!.base64EncodedString()]
        try writePrivate(enclave.dataRepresentation, to: keyFile)
        try writePrivate(JSONSerialization.data(withJSONObject: sealed), to: sealedFile)
    } catch {
        fail("sealing failed: \(error)", 2)
    }
    print("sealed on this Mac for \(account); every prompt names this Apple ID")

case "session":
    guard args.count == 2 else { fail(usage, 2) }
    session(parseStep(args[1]))

default:
    fail(usage, 2)
}
