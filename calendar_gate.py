#!/usr/bin/env python3
"""calendar-gate: read and write an iCloud calendar over CalDAV, one Touch ID per step. Stdlib only.

The app-specific password lives only sealed by this Mac's Secure Enclave and never leaves the
helper (gate.swift). Every command except status and seal opens one session in the helper: the
helper builds the Touch ID prompt from the step this command declares, names the Apple ID in it,
sends the CalDAV requests itself after the touch, and allows only the one write that the prompt
named. This script never sees the password.

  calendar_gate.py status             no prompt: Touch ID, Secure Enclave, sealed key, Apple ID, zone
  calendar_gate.py seal               asks for Apple ID and app-specific password in the terminal
  calendar_gate.py calendars
  calendar_gate.py list [--from 2026-10-01] [--to 2026-10-31] [--calendar NAME]
  calendar_gate.py add "Title" --calendar NAME --start "2026-10-05 11:00" [--end 11:30 | --minutes 30]
                       [--location TEXT] [--url URL] [--notes TEXT] [--tz Europe/Berlin] [--own]
  calendar_gate.py add "Title" --calendar NAME --start 2026-10-05 --all-day [--end 2026-10-07]
  calendar_gate.py delete calendar-gate-<hex> --title "title" --calendar NAME --start "2026-10-05 11:00"

Times are in the Mac's own time zone (from /etc/localtime; the TZ variable does not count) unless
--tz says otherwise. add refuses a second event with the same title within 12 hours (--force
overrides), warns about overlaps and reads the event back from the server before it reports
success. delete only touches events this tool wrote (UID prefix "calendar-gate-") and only if
calendar, title and start match what the prompt showed.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

HERE = Path(__file__).resolve().parent
HELPER_SRC = HERE / "gate.swift"
HELPER_BIN = Path.home() / "Library/Caches/calendar-gate/calendar-gate"
ROOT_URL = "https://caldav.icloud.com/"
UID_PREFIX = "calendar-gate-"
NS = {"d": "DAV:", "c": "urn:ietf:params:xml:ns:caldav", "cs": "http://calendarserver.org/ns/"}
XML_TYPE = 'application/xml; charset="utf-8"'
WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
UTC = dt.timezone.utc
TZ: ZoneInfo = ZoneInfo("UTC")  # set in main() from _system_zone()


def _system_zone() -> ZoneInfo:
    """The Mac's own time zone from the /etc/localtime link (one level). The TZ variable does not
    count, because the helper shows times in this zone too."""
    try:
        target = os.readlink("/etc/localtime")
    except OSError:
        sys.exit("cannot tell this Mac's time zone: /etc/localtime is not a link")
    match = re.search(r"zoneinfo[^/]*/(.+)$", target)
    try:
        return ZoneInfo(match.group(1)) if match else _no_zone(target)
    except (ZoneInfoNotFoundError, ValueError):
        return _no_zone(target)


def _no_zone(target: str):
    sys.exit(f"cannot tell this Mac's time zone from /etc/localtime -> {target}")


def _same(a: str, b: str) -> bool:
    """Equal text, ignoring case and Unicode composition, as the helper compares."""
    return unicodedata.normalize("NFC", a).casefold() == unicodedata.normalize("NFC", b).casefold()


def _clean(text: str) -> str:
    """Server text for the terminal: control, format and separator characters are shown as escapes."""
    return "".join(ch if unicodedata.category(ch) not in ("Cc", "Cf", "Zl", "Zp") or ch == "‍"
                   else f"\\u{ord(ch):04x}" for ch in text)


class Cal:
    def __init__(self, name: str, url: str, shared: bool):
        self.name, self.url, self.shared = name, url, shared


class DAV:
    """CalDAV through the Touch ID helper. One instance is one session: one prompt for one declared
    step. The helper holds the password, sends every request and refuses any write the prompt did
    not name."""

    def __init__(self, step: dict) -> None:
        helper = _helper()
        print("waiting for Touch ID on this Mac ...", flush=True)
        self._helper = subprocess.Popen([helper, "session", json.dumps(step)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ready = self._helper.stdout.readline()  # {"ready": true, ...} comes only after the touch
        if not ready:
            code = self._helper.wait()
            detail = self._helper.stderr.read().decode(errors="replace").strip()
            if code < 0:
                sys.exit(f"the Touch ID helper stopped (signal {-code}); nothing done")
            if code == 4:
                sys.exit("no sealed key on this Mac yet; run: calendar_gate.py seal")
            if code == 6:
                sys.exit(detail or "refused before the Touch ID prompt")
            reason = {1: "not confirmed, nothing done", 3: "no answer within 120 seconds, nothing done"}
            sys.exit(reason.get(code, f"the Touch ID helper failed (exit {code}), nothing done")
                     + (f" ({detail})" if detail else ""))
        self.account = json.loads(ready).get("account", "")
        self._cals: list[Cal] | None = None

    def _call(self, message: dict) -> dict:
        try:
            self._helper.stdin.write((json.dumps(message) + "\n").encode())
            self._helper.stdin.flush()
        except BrokenPipeError:
            pass  # the helper has ended the session; its reason is read below
        line = self._helper.stdout.readline()
        if not line:
            self._helper.wait()
            sys.exit("the Touch ID helper ended the session: "
                     + self._helper.stderr.read().decode(errors="replace").strip())
        answer = json.loads(line)
        if "error" in answer:
            sys.exit(answer["error"])
        return answer

    def request(self, method: str, url: str, body: str | None = None,
                headers: dict[str, str] | None = None) -> tuple[int, bytes, str]:
        # The helper does not follow redirects, so every hop passes its host check again.
        for _ in range(5):
            answer = self._call({"method": method, "url": url, "headers": headers or {}, "body": body})
            status = answer["status"]
            if status in (301, 302, 307, 308) and answer.get("location"):
                url = urllib.parse.urljoin(url, answer["location"])
                continue
            if status == 401:
                sys.exit("iCloud rejected the key (401): app-specific password revoked or changed")
            return status, base64.b64decode(answer.get("body", "")), url
        sys.exit(f"{method} {url}: too many redirects")

    def _propfind(self, url: str, props: str, depth: str) -> tuple[ET.Element, str]:
        body = ('<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:" '
                'xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop>' + props + "</d:prop></d:propfind>")
        status, data, url = self.request("PROPFIND", url, body, {"Depth": depth, "Content-Type": XML_TYPE})
        if status != 207:
            sys.exit(f"PROPFIND -> HTTP {status}")
        return ET.fromstring(data), url

    def calendars(self) -> list[Cal]:
        if self._cals is None:
            root, url = self._propfind(ROOT_URL, "<d:current-user-principal/>", "0")
            principal = urllib.parse.urljoin(url, root.findtext(".//d:current-user-principal/d:href", "", NS).strip())
            root, url = self._propfind(principal, "<c:calendar-home-set/>", "0")
            home = urllib.parse.urljoin(url, root.findtext(".//c:calendar-home-set/d:href", "", NS).strip())
            root, url = self._propfind(
                home, "<d:displayname/><d:resourcetype/><c:supported-calendar-component-set/>", "1")
            self._cals = []
            for resp in root.findall("d:response", NS):
                rtype = resp.find(".//d:resourcetype", NS)
                if rtype is None or rtype.find("c:calendar", NS) is None:
                    continue
                comps = {c.get("name") for c in resp.findall(".//c:supported-calendar-component-set/c:comp", NS)}
                if comps and "VEVENT" not in comps:
                    continue  # reminder lists
                # Calendars that another Apple ID shares with this one carry the calendarserver
                # "shared" marker; the account's own calendars do not.
                shared = rtype.find("cs:shared", NS) is not None
                href = urllib.parse.urljoin(url, resp.findtext("d:href", "", NS).strip())
                self._cals.append(Cal(resp.findtext(".//d:displayname", "", NS).strip(), href, shared))
        return self._cals

    def calendar(self, name: str) -> Cal:
        """The one calendar with this name; two of the same name are refused, as the helper does."""
        cals = self.calendars()
        hits = [c for c in cals if _same(c.name, name.strip())]
        if not hits:
            sys.exit(f"no calendar {name!r}; there are: " + ", ".join(_clean(c.name) for c in cals))
        if len(hits) > 1:
            kinds = ", ".join(f"{_clean(c.name)} ({'shared' if c.shared else 'own'})" for c in hits)
            sys.exit(f"{len(hits)} calendars are called {name!r} ({kinds}); rename one so the prompt is clear")
        return hits[0]

    def events(self, cal: Cal, start: dt.datetime, end: dt.datetime) -> list[dict]:
        rng = f'start="{_utc(start)}" end="{_utc(end)}"'
        # Ask the server to expand recurring series into the instances inside the range; fall
        # back to plain data (series then show their first start) if it refuses.
        for data_prop in (f"<c:calendar-data><c:expand {rng}/></c:calendar-data>", "<c:calendar-data/>"):
            body = ('<?xml version="1.0" encoding="utf-8"?><c:calendar-query xmlns:d="DAV:" '
                    'xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/>' + data_prop + "</d:prop>"
                    '<c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">'
                    f"<c:time-range {rng}/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>")
            status, data, _ = self.request("REPORT", cal.url, body, {"Depth": "1", "Content-Type": XML_TYPE})
            if status == 207:
                break
        else:
            sys.exit(f"REPORT {cal.name} -> HTTP {status}")
        out = []
        for resp in ET.fromstring(data).findall("d:response", NS):
            for ev in _vevents(resp.findtext(".//c:calendar-data", "", NS)):
                ev["calendar"] = cal.name
                out.append(ev)
        return out

    def add(self, cal: Cal) -> tuple[str, dict]:
        """Writes the event this session was opened for; the helper builds it from the prompt's data."""
        answer = self._call({"op": "create", "calendar": cal.url})
        status, uid, target = answer["status"], answer["uid"], answer["url"]
        if status not in (201, 204):
            body = base64.b64decode(answer.get("body", ""))[:300].decode(errors="replace")
            sys.exit(f"PUT -> HTTP {status}: {_clean(body)}")
        status, data, _ = self.request("GET", target)
        found = _vevents(data.decode()) if status == 200 else []
        if not found:
            sys.exit(f"written, but reading it back failed (HTTP {status}); check with: list")
        found[0]["calendar"] = cal.name
        return uid, found[0]

    def find(self, cal: Cal, uid: str) -> tuple[str, dict] | None:
        target = cal.url.rstrip("/") + "/" + urllib.parse.quote(uid) + ".ics"
        status, data, _ = self.request("GET", target)
        if status == 404:
            return None
        if status != 200:
            sys.exit(f"GET in {cal.name} -> HTTP {status}")
        found = _vevents(data.decode())
        ev = found[0] if found else {"summary": uid, "start": None, "end": None}
        ev["calendar"] = cal.name
        return target, ev

    def remove(self, target: str) -> None:
        # The helper checks calendar, UID, title and start once more before it deletes.
        status = self._call({"op": "delete", "url": target})["status"]
        if status not in (200, 204):
            sys.exit(f"DELETE -> HTTP {status}")


# --- iCalendar text ------------------------------------------------------------------------

def _utc(t: dt.datetime) -> str:
    return t.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def _unescape(text: str) -> str:
    out, i = [], 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            out.append("\n" if text[i + 1] in "nN" else text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _unfold(text: str) -> list[str]:
    lines: list[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw[:1] in (" ", "\t") and lines:
            lines[-1] += raw[1:]
        elif raw:
            lines.append(raw)
    return lines


def _prop(line: str) -> tuple[str, dict[str, str], str]:
    quoted = False
    for i, ch in enumerate(line):
        if ch == '"':
            quoted = not quoted
        elif ch == ":" and not quoted:
            name, *params = line[:i].split(";")
            return name.upper(), dict(p.split("=", 1) for p in params if "=" in p), line[i + 1:]
    return line.upper(), {}, ""


def _vevents(text: str) -> list[dict]:
    events, cur, nested, skipped = [], None, 0, 0
    for line in _unfold(text):
        name, params, value = _prop(line)
        if name == "BEGIN":
            if cur is None and value == "VEVENT":
                cur = {}
            elif cur is not None:
                nested += 1  # VALARM and friends
        elif name == "END":
            if cur is not None and nested:
                nested -= 1
            elif cur is not None and value == "VEVENT":
                try:
                    events.append(_event(cur))
                except (ValueError, KeyError, IndexError):
                    skipped += 1
                cur = None
        elif cur is not None and not nested and name not in cur:
            cur[name] = (params, value)
    if skipped:
        print(f"note: skipped {skipped} event(s) whose dates this tool cannot read", file=sys.stderr)
    return events


class _UnknownZone(Exception):
    pass


def _when(params: dict[str, str], value: str):
    value = value.strip()
    if params.get("VALUE") == "DATE" or len(value) == 8:
        return dt.date(int(value[:4]), int(value[4:6]), int(value[6:8]))
    naive = dt.datetime.strptime(value[:15], "%Y%m%dT%H%M%S")
    if value.endswith("Z"):
        return naive.replace(tzinfo=UTC).astimezone(TZ)
    if "TZID" not in params:
        return naive.replace(tzinfo=TZ)
    try:
        return naive.replace(tzinfo=ZoneInfo(params["TZID"].strip('"'))).astimezone(TZ)
    except (ZoneInfoNotFoundError, ValueError):
        raise _UnknownZone(naive.replace(tzinfo=TZ))


def _when_marked(params: dict[str, str], value: str):
    """Like _when, but a time zone the Mac does not know gives local time plus a flag."""
    try:
        return _when(params, value), False
    except _UnknownZone as guess:
        return guess.args[0], True


def _duration(value: str) -> dt.timedelta:
    m = re.fullmatch(r"([+-])?P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?", value.strip())
    if not m:
        return dt.timedelta(0)
    sign, w, d, h, mi, s = m.groups()
    td = dt.timedelta(weeks=int(w or 0), days=int(d or 0), hours=int(h or 0), minutes=int(mi or 0),
                      seconds=int(s or 0))
    return -td if sign == "-" else td


def _event(props: dict) -> dict:
    def text(key: str) -> str:
        return _unescape(props[key][1]) if key in props else ""

    unknown = False
    start = None
    if "DTSTART" in props:
        start, unknown = _when_marked(*props["DTSTART"])
    if "DTEND" in props:
        end, flag = _when_marked(*props["DTEND"])
        unknown = unknown or flag
    elif "DURATION" in props and start is not None:
        end = start + _duration(props["DURATION"][1])
    elif start is not None and not isinstance(start, dt.datetime):
        end = start + dt.timedelta(days=1)
    else:
        end = start
    return {"uid": text("UID"), "summary": text("SUMMARY"), "start": start, "end": end,
            "location": text("LOCATION"), "url": props["URL"][1] if "URL" in props else "",
            "notes": text("DESCRIPTION"), "series": "RRULE" in props, "zone_unknown": unknown}


# --- output and input ----------------------------------------------------------------------

def _span(ev: dict) -> tuple[dt.datetime, dt.datetime]:
    def moment(x):
        return x if isinstance(x, dt.datetime) else dt.datetime.combine(x, dt.time.min, TZ)
    start = moment(ev["start"])
    return start, moment(ev["end"]) if ev["end"] is not None else start


def _line(ev: dict) -> str:
    s, e = ev["start"], ev["end"]
    if s is None:
        when = "?"
    elif isinstance(s, dt.datetime):
        when = f"{WEEKDAYS[s.weekday()]} {s:%Y-%m-%d %H:%M}-" + (f"{e:%H:%M}" if e.date() == s.date() else f"{e:%Y-%m-%d %H:%M}")
    else:
        last = e - dt.timedelta(days=1) if e and e > s else s
        when = f"{WEEKDAYS[s.weekday()]} {s:%Y-%m-%d}" + (f" to {last:%Y-%m-%d}" if last != s else "") + " all day"
    extra = " (series)" if ev.get("series") else ""
    extra += " (unknown time zone, shown as local time)" if ev.get("zone_unknown") else ""
    uid = f"  uid={ev['uid']}" if ev.get("uid", "").startswith(UID_PREFIX) else ""
    return f"{when}  [{_clean(ev.get('calendar', '?'))}]  {_clean(ev['summary'])}{extra}{uid}"


def _moment(text: str, zone: ZoneInfo):
    text = text.strip()
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%d.%m.%Y %H:%M"):
        try:
            return dt.datetime.strptime(text, fmt).replace(tzinfo=zone)
        except ValueError:
            pass
    for fmt in ("%Y-%m-%d", "%d.%m.%Y"):
        try:
            return dt.datetime.strptime(text, fmt).date()
        except ValueError:
            pass
    sys.exit(f"cannot read {text!r}; use 2026-10-05 11:00 or 2026-10-05")


def _day(text: str) -> dt.date:
    d = _moment(text, TZ)
    return d.date() if isinstance(d, dt.datetime) else d


def _zone(name: str | None) -> ZoneInfo:
    if not name:
        return TZ
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        sys.exit(f"unknown time zone {name!r}; use a name like Europe/Berlin")


# --- Touch ID helper ------------------------------------------------------------------------

def _build(target: Path) -> None:
    """Compiles gate.swift next to target, signs it with the hardened runtime (no code injection
    into the running helper) and then moves it into place in one step."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.build-{os.getpid()}")
    try:
        build = subprocess.run(["xcrun", "swiftc", "-O", "-o", str(tmp), str(HELPER_SRC)],
                               capture_output=True, text=True)
        if build.returncode != 0:
            sys.exit("could not build the Touch ID helper: " + build.stderr.strip()[-400:])
        sign = subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime", str(tmp)],
                              capture_output=True, text=True)
        if sign.returncode != 0:
            sys.exit("could not sign the Touch ID helper: " + sign.stderr.strip()[-400:])
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            tmp.unlink()


def _helper() -> str:
    """The Touch ID helper, compiled from gate.swift on first use and whenever the source changes.
    A lock keeps two runs from building at the same time."""
    digest = hashlib.sha256(HELPER_SRC.read_bytes()).hexdigest()
    stamp = HELPER_BIN.with_name(HELPER_BIN.name + ".sha256")
    HELPER_BIN.parent.mkdir(parents=True, exist_ok=True)
    with open(HELPER_BIN.with_name(".build.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not HELPER_BIN.exists() or not stamp.exists() or stamp.read_text().strip() != digest:
            _build(HELPER_BIN)
            stamp.write_text(digest + "\n")
    return str(HELPER_BIN)


# --- commands ------------------------------------------------------------------------------

def cmd_status(a) -> None:
    check = subprocess.run([_helper(), "check"], capture_output=True, text=True)
    print((check.stdout or check.stderr).strip())
    sys.exit(check.returncode)


def cmd_seal(a) -> None:
    # A fresh build for sealing, so a helper swapped in the cache cannot read the password. The
    # helper asks for Apple ID and password on the terminal itself; this script never sees them.
    with tempfile.TemporaryDirectory() as tmp:
        helper = Path(tmp) / "calendar-gate"
        _build(helper)
        sys.exit(subprocess.run([str(helper), "seal"]).returncode)


def cmd_calendars(a) -> None:
    dav = DAV({"do": "calendars"})
    for c in dav.calendars():
        print(f"{_clean(c.name)}: " + ("shared with this Apple ID" if c.shared else "this Apple ID's own calendar"))


def cmd_list(a) -> None:
    first = _day(a.frm) if a.frm else dt.datetime.now(TZ).date()
    last = _day(a.to) if a.to else first + dt.timedelta(days=13)
    if last < first:
        sys.exit("--to lies before --from")
    start = dt.datetime.combine(first, dt.time.min, TZ)
    end = dt.datetime.combine(last + dt.timedelta(days=1), dt.time.min, TZ)
    dav = DAV({"do": "list", "from": first.isoformat(), "to": last.isoformat()})
    cals = [dav.calendar(a.calendar)] if a.calendar else dav.calendars()
    events = [ev for c in cals for ev in dav.events(c, start, end)]
    events.sort(key=lambda ev: _span(ev)[0])
    for ev in events:
        print(_line(ev))
    print(f"{len(events)} event(s) {first:%Y-%m-%d} to {last:%Y-%m-%d} in " + ", ".join(_clean(c.name) for c in cals))


def cmd_add(a) -> None:
    zone = _zone(a.tz)
    start = _moment(a.start, zone)
    if a.all_day or not isinstance(start, dt.datetime):
        first = start.date() if isinstance(start, dt.datetime) else start
        last = _day(a.end) if a.end else first
        if last < first:
            sys.exit("--end lies before --start")
        all_day, start, end = True, first, last + dt.timedelta(days=1)
        window = (dt.datetime.combine(start, dt.time.min, TZ), dt.datetime.combine(end, dt.time.min, TZ))
    else:
        if a.end and re.fullmatch(r"\d{1,2}:\d{2}", a.end.strip()):
            hour, minute = map(int, a.end.strip().split(":"))
            if hour > 23 or minute > 59:
                sys.exit(f"--end {a.end!r} is not a time of day; use 00:00 to 23:59")
            end = start.replace(hour=hour, minute=minute)
            if end <= start:
                sys.exit(f"--end {a.end} lies before --start; for an end after midnight give the date, "
                         f"e.g. --end '{(start + dt.timedelta(days=1)):%Y-%m-%d} {a.end}'")
        elif a.end:
            end = _moment(a.end, zone)
            if not isinstance(end, dt.datetime):
                sys.exit("--end needs a time, e.g. 11:30")
        else:
            minutes = 60 if a.minutes is None else a.minutes
            if minutes <= 0:
                sys.exit("--minutes must be more than 0")
            # Real minutes, also across a daylight saving change.
            end = (start.astimezone(UTC) + dt.timedelta(minutes=minutes)).astimezone(zone)
        if end <= start:
            sys.exit("--end must lie after --start")
        all_day, window = False, (start, end)
    title = unicodedata.normalize("NFC", a.title.strip())
    calendar = a.calendar.strip()

    # The helper builds the prompt and the event from exactly these fields.
    dav = DAV({"do": "add", "calendar": calendar, "title": title, "all_day": all_day,
               "start": f"{start:%Y%m%d}" if all_day else _utc(start),
               "end": f"{end:%Y%m%d}" if all_day else _utc(end),
               "location": a.location or "", "url": a.url or "", "notes": a.notes or ""})
    cals = dav.calendars()
    target = dav.calendar(calendar)
    if not target.shared and any(c.shared for c in cals) and not a.own:
        shared = ", ".join(_clean(c.name) for c in cals if c.shared)
        sys.exit(f"{_clean(target.name)!r} is this Apple ID's own calendar, which you may not see; "
                 f"shared with it: {shared}. Use --own to write there anyway.")

    near = [ev for c in cals for ev in dav.events(c, window[0] - dt.timedelta(hours=12),
                                                   window[1] + dt.timedelta(hours=12))]
    dupes = [ev for ev in near if _same(ev["summary"].strip(), title)]
    if dupes and not a.force:
        for ev in dupes:
            print("already there:", _line(ev))
        sys.exit("nothing written (same title within 12 hours; --force writes anyway)")
    for ev in near:
        s, e = _span(ev)
        if s < window[1] and window[0] < e and ev not in dupes:
            print("overlaps:", _line(ev))

    uid, ev = dav.add(target)
    print("OK", _line(ev))
    for key in ("location", "url", "notes"):
        if ev.get(key):
            print(f"   {key}: " + _clean(ev[key].replace("\n", " / ")))


def cmd_delete(a) -> None:
    if not a.uid.startswith(UID_PREFIX):
        sys.exit(f"refusing: only events this tool wrote (uid {UID_PREFIX}...) can be deleted")
    title = unicodedata.normalize("NFC", a.title.strip())
    calendar = a.calendar.strip()
    when = _moment(a.start, TZ)
    all_day = not isinstance(when, dt.datetime)
    dav = DAV({"do": "delete", "uid": a.uid, "title": title, "calendar": calendar, "all_day": all_day,
               "start": f"{when:%Y%m%d}" if all_day else _utc(when)})
    hit = dav.find(dav.calendar(calendar), a.uid)
    if hit is None:
        sys.exit(f"no event {a.uid} in {calendar!r}")
    target, ev = hit
    # The prompt showed calendar, start and title; delete only if the event really matches.
    if not _same(ev["summary"].strip(), title):
        sys.exit(f"the event is called {_clean(ev['summary'])!r}, not {title!r}; nothing deleted")
    starts = ev["start"] if all_day else (ev["start"].astimezone(UTC) if isinstance(ev["start"], dt.datetime) else None)
    if starts != (when if all_day else when.astimezone(UTC)):
        sys.exit(f"the event starts {_line(ev)}, not at {a.start}; nothing deleted")
    dav.remove(target)
    print("deleted:", _line(ev))


def main() -> None:
    global TZ
    p = argparse.ArgumentParser(description="An iCloud calendar over CalDAV, one Touch ID per step")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="no prompt: Touch ID, Secure Enclave, sealed key, Apple ID, time zone")
    sub.add_parser("seal", help="seal an Apple ID and its app-specific password for this Mac")
    sub.add_parser("calendars", help="calendars the Apple ID sees and whether they are shared with it")
    pl = sub.add_parser("list", help="events in a date range (default: today + 13 days)")
    pl.add_argument("--from", dest="frm")
    pl.add_argument("--to")
    pl.add_argument("--calendar", help="only this calendar (default: all)")
    pa = sub.add_parser("add", help="write one event")
    pa.add_argument("title")
    pa.add_argument("--calendar", required=True, help="name of the calendar, see: calendars")
    pa.add_argument("--start", required=True, help='"2026-10-05 11:00", or 2026-10-05 for all day')
    pa.add_argument("--end", help='"11:30", "2026-10-05 11:30", or the last day of an all-day span')
    pa.add_argument("--minutes", type=int, help="length if --end is missing (default 60)")
    pa.add_argument("--all-day", action="store_true")
    pa.add_argument("--location")
    pa.add_argument("--url", help="http or https address")
    pa.add_argument("--notes")
    pa.add_argument("--tz", help="time zone of the given times (default: this Mac's); the prompt shows Mac time")
    pa.add_argument("--force", action="store_true", help="write even if the same title is already there")
    pa.add_argument("--own", action="store_true", help="write into the Apple ID's own calendar although others are shared")
    pd = sub.add_parser("delete", help="delete an event this tool wrote")
    pd.add_argument("uid")
    pd.add_argument("--title", required=True, help="the event's title; shown in the prompt and checked")
    pd.add_argument("--calendar", required=True, help="the event's calendar; shown in the prompt and checked")
    pd.add_argument("--start", required=True, help='the event\'s start, "2026-10-05 11:00" or 2026-10-05 for all day')
    a = p.parse_args()
    if a.cmd not in ("status", "seal"):
        TZ = _system_zone()
    {"status": cmd_status, "seal": cmd_seal, "calendars": cmd_calendars, "list": cmd_list,
     "add": cmd_add, "delete": cmd_delete}[a.cmd](a)


if __name__ == "__main__":
    main()
