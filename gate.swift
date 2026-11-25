// calendar-gate helper: a Touch ID gate between an AI agent and an iCloud calendar.
//
// The CalDAV password (an Apple app-specific password) is sealed with a key in this Mac's Secure
// Enclave. Only a Touch ID confirmation (or the login password) opens it, and only inside this
// process. calendar_gate.py declares one step; this helper builds the Touch ID prompt from that
// step and, after the touch, sends the CalDAV requests itself. Reading is open during a session.
// The only write is the one the prompt named: one new event, built here from the declared fields
// (add), or the deletion of one event this tool wrote, after its UID and title are checked
// (delete). Any other request ends the session.
//
// Files: ~/Library/Application Support/calendar-gate/enclave.key  opaque, usable only on this Mac
//        ~/Library/Application Support/calendar-gate/sealed.json  AES-GCM box (ECIES with the enclave key)
//
//   calendar-gate check            Touch ID, Secure Enclave, sealed key present? (no prompt)
//   calendar-gate seal < payload   seals {"apple_id": ..., "password": ...} from stdin (no prompt)
//   calendar-gate session STEP     Touch ID prompt for STEP, then one JSON request per stdin line
//                                  and one JSON answer per stdout line
//
// STEP is JSON: {"do":"calendars"}, {"do":"list","from":"2026-10-01","to":"2026-10-14"},
//   {"do":"add","calendar":"Private","title":"...","start":"20261005T090000Z","end":"20261005T093000Z",
//   "all_day":false,"location":"...","url":"...","notes":"..."} (all day: "start":"20261005",
//   "end":"20261006", end exclusive) or {"do":"delete","uid":"calendar-gate-<32 hex>","title":"..."}.
// Requests: {"method":"PROPFIND|REPORT|GET","url":...,"headers":{"Depth":...,"Content-Type":...},
//   "body":...}, {"op":"create","calendar":<collection url>} (add, once) or
//   {"op":"delete","url":<event url>} (delete, once).
// Answers: {"status":...,"body":<base64>,"location":...,"etag":...}, for create also "uid" and
//   "url"; or {"error":...}. The first line of a session is {"ready":true}.
// Exit codes: 1 not confirmed, 2 usage, 3 no answer within 120 seconds, 4 no sealed key,
//   5 request refused, 6 step refused before the prompt.
//
// macOS shows the prompt as "<program> is trying to <reason>." in the system language. The
// reasons exist in English, German and Dutch; other languages get English.
// Limit: a program that runs as the same user can still load the enclave key itself and show a
// prompt of its own. Touch ID protects only if you touch when you expect a prompt and it says
// what you expect.
//
// calendar_gate.py compiles this on demand into ~/Library/Caches/calendar-gate/.
// Built with -D CALENDAR_GATE_SELFTEST it skips Touch ID, takes the key from the environment
// variable CALENDAR_GATE_SELFTEST_PAYLOAD, takes the prompt language from
// CALENDAR_GATE_SELFTEST_LANG and also talks to http://127.0.0.1 and http://localhost; only
// test_calendar_gate.py builds it that way.

import CryptoKit
import Foundation
import LocalAuthentication

let dir = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/calendar-gate", isDirectory: true)
let keyFile = dir.appendingPathComponent("enclave.key")
let sealedFile = dir.appendingPathComponent("sealed.json")
let info = Data("calendar-gate v1".utf8)
let uidPrefix = "calendar-gate-"
let usage = "usage: calendar-gate check | seal < payload | session STEP-JSON"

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

// MARK: - Unlocking

/// Opens the sealed key after the user's touch and exits unless the user confirms.
func unlock(reason: String) -> Data {
    #if CALENDAR_GATE_SELFTEST
    guard let payload = ProcessInfo.processInfo.environment["CALENDAR_GATE_SELFTEST_PAYLOAD"] else {
        fail("no sealed key on this Mac", 4)
    }
    return Data(payload.utf8)
    #else
    guard let blob = try? Data(contentsOf: keyFile), let raw = try? Data(contentsOf: sealedFile),
          let json = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
          let eph = (json["ephemeral"] as? String).flatMap({ Data(base64Encoded: $0) }),
          let boxData = (json["box"] as? String).flatMap({ Data(base64Encoded: $0) }) else {
        fail("no sealed key on this Mac", 4)
    }
    let context = LAContext()
    context.localizedReason = reason
    let answered = DispatchSemaphore(value: 0)
    let result = Box<Result<Data, Error>>(.failure(CocoaError(.userCancelled)))
    DispatchQueue.global().async {
        result.value = Result {
            let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: blob, authenticationContext: context)
            let ephemeral = try P256.KeyAgreement.PublicKey(x963Representation: eph)
            let secret = try enclave.sharedSecretFromKeyAgreement(with: ephemeral)  // Touch ID happens here
            return try AES.GCM.open(AES.GCM.SealedBox(combined: boxData),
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
    #endif
}

// MARK: - The declared step and its prompt

struct Words {
    let days: [String]    // Calendar weekday 1 is Sunday
    let months: [String]
    let dayFormat: String // %1$@ weekday, %2$ld day, %3$@ month
    let calendars, look, add, delete, through, until, allDay: String
}

let wordsByLanguage: [String: Words] = [
    "en": Words(days: ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"],
                months: ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
                dayFormat: "%1$@ %2$ld %3$@", calendars: "look at your calendars", look: "look at your calendar: %@",
                add: "add an event to %@: %@, %@", delete: "delete an event from your calendar: %@",
                through: "to", until: "to", allDay: "all day"),
    "de": Words(days: ["So", "Mo", "Di", "Mi", "Do", "Fr", "Sa"],
                months: ["Jan", "Feb", "Mär", "Apr", "Mai", "Jun", "Jul", "Aug", "Sep", "Okt", "Nov", "Dez"],
                dayFormat: "%1$@ %2$ld. %3$@", calendars: "die Kalender anzusehen", look: "den Kalender anzusehen: %@",
                add: "einen Termin in %@ einzutragen: %@, %@", delete: "einen Termin aus dem Kalender zu löschen: %@",
                through: "bis", until: "bis", allDay: "ganztägig"),
    "nl": Words(days: ["zo", "ma", "di", "wo", "do", "vr", "za"],
                months: ["jan", "feb", "mrt", "apr", "mei", "jun", "jul", "aug", "sep", "okt", "nov", "dec"],
                dayFormat: "%1$@ %2$ld %3$@", calendars: "je agenda's te bekijken", look: "je agenda te bekijken: %@",
                add: "een afspraak in %@ te zetten: %@, %@", delete: "een afspraak uit je agenda te verwijderen: %@",
                through: "t/m", until: "tot", allDay: "hele dag"),
]

let language: String = {
    #if CALENDAR_GATE_SELFTEST
    if let forced = ProcessInfo.processInfo.environment["CALENDAR_GATE_SELFTEST_LANG"] { return forced }
    #endif
    let first = (Locale.preferredLanguages.first ?? "en").lowercased()
    return ["de", "nl"].first(where: { first.hasPrefix($0) }) ?? "en"
}()
let words = wordsByLanguage[language] ?? wordsByLanguage["en"]!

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

let local = gregorian(TimeZone.current)                 // what the user's devices show
let dateOnly = gregorian(TimeZone(identifier: "UTC")!)  // all-day values carry no zone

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

/// Direction marks can make a prompt read differently from what gets written.
let bidi: Set<UInt32> = [0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
                         0x2066, 0x2067, 0x2068, 0x2069]

func field(_ value: Any?, _ name: String, max: Int, required: Bool = false, multiline: Bool = false) -> String {
    if value == nil || value is NSNull {
        if required { fail("refused before the prompt: \(name) is missing", 6) }
        return ""
    }
    guard let raw = value as? String else { fail("refused before the prompt: \(name) must be text", 6) }
    let text = raw.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        .trimmingCharacters(in: .whitespacesAndNewlines)
    for scalar in text.unicodeScalars {
        let control = scalar.properties.generalCategory == .control
            && !(multiline && (scalar == "\n" || scalar == "\t"))
        if control || bidi.contains(scalar.value) {
            fail("refused before the prompt: \(name) contains control characters", 6)
        }
    }
    if required && text.isEmpty { fail("refused before the prompt: \(name) is empty", 6) }
    if text.count > max { fail("refused before the prompt: \(name) is longer than \(max) characters", 6) }
    return text
}

func link(_ value: Any?) -> String {
    let text = field(value, "url", max: 2000)
    guard !text.isEmpty else { return text }
    guard !text.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) }),
          let url = URL(string: text), url.scheme != nil else {
        fail("refused before the prompt: url is not a web address", 6)
    }
    return text
}

struct Step {
    var kind = ""
    var calendar = "", title = "", uid = "", location = "", url = "", notes = ""
    var allDay = false
    var start = Date(), end = Date()
    var reason = ""
}

func short(_ text: String) -> String {
    text.count > 120 ? String(text.prefix(119)) + "…" : text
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

func parseStep(_ json: String) -> Step {
    guard let object = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any],
          let kind = object["do"] as? String else {
        fail("refused before the prompt: the step must be JSON with \"do\"", 6)
    }
    var s = Step()
    s.kind = kind
    switch kind {
    case "calendars":
        s.reason = words.calendars
    case "list":
        guard let first = stamp(object["from"], isoDay), let last = stamp(object["to"], isoDay), last >= first else {
            fail("refused before the prompt: list needs \"from\" and \"to\" as yyyy-MM-dd", 6)
        }
        let span = day(first, dateOnly) + (last > first ? " \(words.through) \(day(last, dateOnly))" : "")
        s.reason = String(format: words.look, span)
    case "add":
        s.calendar = field(object["calendar"], "calendar", max: 100, required: true)
        s.title = field(object["title"], "title", max: 200, required: true)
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
        s.reason = String(format: words.add, s.calendar, when(s), short(s.title))
    case "delete":
        s.uid = object["uid"] as? String ?? ""
        guard s.uid.range(of: "^\(uidPrefix)[0-9a-f]{32}$", options: .regularExpression) != nil else {
            fail("refused before the prompt: only events this tool wrote (uid \(uidPrefix)<32 hex>) can be deleted", 6)
        }
        s.title = field(object["title"], "title", max: 200, required: true)
        s.reason = String(format: words.delete, short(s.title))
    default:
        fail("refused before the prompt: unknown step \(kind)", 6)
    }
    return s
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

/// RFC 5545: at most 75 octets per line, never splitting a character.
func fold(_ line: String) -> String {
    var parts: [String] = [], current = "", used = 0, limit = 75
    for ch in line {
        let size = String(ch).utf8.count
        if used + size > limit {
            parts.append(current)
            current = ""
            used = 0
            limit = 74  // continuation lines start with a space
        }
        current.append(ch)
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

/// Top-level properties of the first VEVENT, first occurrence of each.
func eventProperties(_ text: String) -> [String: String] {
    var lines: [String] = []
    let normalized = text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
    for raw in normalized.split(separator: "\n") {
        if let first = raw.first, first == " " || first == "\t", !lines.isEmpty {
            lines[lines.count - 1] += raw.dropFirst()
        } else {
            lines.append(String(raw))
        }
    }
    var props: [String: String] = [:], inside = false, nested = 0
    for line in lines {
        var quoted = false
        guard let colon = line.firstIndex(where: { ch in
            if ch == "\"" { quoted.toggle() }
            return ch == ":" && !quoted
        }) else { continue }
        let name = (line[..<colon].split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)
            .first.map(String.init) ?? "").uppercased()
        let value = String(line[line.index(after: colon)...])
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
    guard url.user == nil, url.password == nil, let host = url.host?.lowercased() else { return false }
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

let xmlType = "application/xml; charset=\"utf-8\""
let nameQuery = "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:propfind xmlns:d=\"DAV:\"><d:prop>"
    + "<d:displayname/><d:resourcetype/></d:prop></d:propfind>"

/// Name of a collection and whether it is a calendar, from a Depth 0 PROPFIND answer.
func collection(_ data: Data) -> (name: String, calendar: Bool)? {
    guard let doc = try? XMLDocument(data: data) else { return nil }
    let name = (try? doc.nodes(forXPath: "//*[local-name()='displayname']"))?.first?.stringValue ?? ""
    let marks = (try? doc.nodes(forXPath: "//*[local-name()='resourcetype']/*[local-name()='calendar']")) ?? []
    return (name.trimmingCharacters(in: .whitespacesAndNewlines), !marks.isEmpty)
}

func session(_ step: Step) -> Never {
    let key = unlock(reason: step.reason)
    guard let creds = (try? JSONSerialization.jsonObject(with: key)) as? [String: Any],
          let user = creds["apple_id"] as? String, let password = creds["password"] as? String else {
        fail("the sealed key has an unknown format", 2)
    }
    let auth = "Basic " + Data("\(user):\(password)".utf8).base64EncodedString()
    var ready: [String: Any] = ["ready": true]
    #if CALENDAR_GATE_SELFTEST
    ready["prompt"] = step.reason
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
            // The prompt named the calendar: write only into a calendar collection of that name.
            guard case .success(let probe) = send("PROPFIND", home, ["Depth": "0", "Content-Type": xmlType],
                                                  Data(nameQuery.utf8), auth),
                  probe.status == 207, let found = collection(probe.body), found.calendar,
                  found.name.compare(step.calendar, options: .caseInsensitive) == .orderedSame else {
                refuse("this address is not the calendar \(step.calendar)")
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
            // The prompt named the title: delete only if the event still carries it.
            guard case .success(let current) = send("GET", target, [:], nil, auth), current.status == 200 else {
                refuse("could not read the event before deleting it")
            }
            let props = eventProperties(String(decoding: current.body, as: UTF8.self))
            let title = unescapeText(props["SUMMARY"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard props["UID"]?.trimmingCharacters(in: .whitespaces) == step.uid,
                  title.compare(step.title, options: .caseInsensitive) == .orderedSame else {
                refuse("the event is not \"\(step.title)\" with uid \(step.uid)")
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
    let sealed = FileManager.default.fileExists(atPath: keyFile.path)
        && FileManager.default.fileExists(atPath: sealedFile.path)
    print("touchid=\(context.biometryType == .touchID) prompt=\(canAsk) enclave=\(SecureEnclave.isAvailable) sealed=\(sealed)")
    exit(canAsk && SecureEnclave.isAvailable ? 0 : 2)

case "seal":
    let payload = FileHandle.standardInput.readDataToEndOfFile()
    guard !payload.isEmpty else { fail("nothing to seal on stdin", 2) }
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil) else {
        fail("could not create the access control", 2)
    }
    do {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: enclave.publicKey)
        let box = try AES.GCM.seal(payload, using: boxKey(secret, ephemeral.publicKey, enclave.publicKey))
        let sealed: [String: Any] = ["v": 1,
                                     "ephemeral": ephemeral.publicKey.x963Representation.base64EncodedString(),
                                     "box": box.combined!.base64EncodedString()]
        try writePrivate(enclave.dataRepresentation, to: keyFile)
        try writePrivate(JSONSerialization.data(withJSONObject: sealed), to: sealedFile)
    } catch {
        fail("sealing failed: \(error)", 2)
    }
    print("sealed")

case "session":
    guard args.count == 2 else { fail(usage, 2) }
    session(parseStep(args[1]))

default:
    fail(usage, 2)
}
