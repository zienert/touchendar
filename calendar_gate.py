#!/usr/bin/env python3
"""calendar-gate: read and write an iCloud calendar over CalDAV, one Touch ID per step. Stdlib only.

The app-specific password lives only sealed by this Mac's Secure Enclave and never leaves the
helper (gate.swift). Every command except status and seal opens one session in the helper: the
helper builds the Touch ID prompt from the step this command declares, sends the CalDAV requests
itself after the touch, and allows only the one write that the prompt named. This script never
sees the password.

  calendar_gate.py status                 no prompt: Touch ID, Secure Enclave, sealed key present?
  calendar_gate.py seal [--from-env PATH] store Apple ID and app-specific password (asks at a hidden prompt)
  calendar_gate.py calendars
  calendar_gate.py list [--from 2026-10-01] [--to 2026-10-31] [--calendar NAME]
  calendar_gate.py add "Title" --calendar NAME --start "2026-10-05 11:00" [--end 11:30 | --minutes 30]
                       [--location TEXT] [--url URL] [--notes TEXT] [--tz Europe/Berlin]
  calendar_gate.py add "Title" --calendar NAME --start 2026-10-05 --all-day [--end 2026-10-07]
  calendar_gate.py delete calendar-gate-<hex> --title "exact title"

add refuses a second event with the same title within 12 hours (--force overrides), warns about
overlaps and reads the event back from the server before it reports success. delete only touches
events this tool wrote (UID prefix "calendar-gate-") and only if the event carries the title that
the prompt showed.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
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


def _local_zone() -> ZoneInfo:
    """The Mac's time zone by name, so that dates after a daylight saving change come out right."""
    name = os.environ.get("TZ", "").lstrip(":")
    if not name:
        target = os.path.realpath("/etc/localtime")
        name = target.split("zoneinfo/", 1)[1] if "zoneinfo/" in target else "UTC"
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo("UTC")


TZ = _local_zone()


class Cal:
    def __init__(self, name: str, url: str, shared: bool):
        self.name, self.url, self.shared = name, url, shared


def _read_env(path: Path) -> dict[str, str]:
    vals = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip().strip("'\"")
    return vals


class DAV:
    """CalDAV through the Touch ID helper. One instance is one session: one prompt for one declared
    step. The helper holds the password, sends every request and refuses any write the prompt did
    not name."""

    def __init__(self, step: dict) -> None:
        print("waiting for Touch ID on this Mac ...", flush=True)
        self._helper = subprocess.Popen([_helper(), "session", json.dumps(step)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if not self._helper.stdout.readline():  # {"ready": true} comes only after the touch
            code = self._helper.wait()
            detail = self._helper.stderr.read().decode(errors="replace").strip()
            if code == 4:
                sys.exit("no sealed key on this Mac yet; run: calendar_gate.py seal")
            if code == 6:
                sys.exit(detail or "refused before the Touch ID prompt")
            sys.exit("not confirmed, nothing done" + (f" ({detail})" if detail else ""))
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
            sys.exit(f"PUT -> HTTP {status}: {body}")
        status, data, _ = self.request("GET", target)
        found = _vevents(data.decode()) if status == 200 else []
        if not found:
            sys.exit(f"written, but reading it back failed (HTTP {status}); check with: list")
        found[0]["calendar"] = cal.name
        return uid, found[0]

    def find(self, uid: str) -> tuple[str, dict] | None:
        for cal in self.calendars():
            target = cal.url.rstrip("/") + "/" + urllib.parse.quote(uid) + ".ics"
            status, data, _ = self.request("GET", target)
            if status == 404:
                continue
            if status != 200:
                sys.exit(f"GET in {cal.name} -> HTTP {status}")
            found = _vevents(data.decode())
            ev = found[0] if found else {"summary": uid, "start": None, "end": None}
            ev["calendar"] = cal.name
            return target, ev
        return None

    def remove(self, target: str) -> None:
        # The helper checks the event's UID and title once more before it deletes.
        status = self._call({"op": "delete", "url": target})["status"]
        if status not in (200, 204):
            sys.exit(f"DELETE -> HTTP {status}")


# --- iCalendar text ------------------------------------------------------------------------

def _utc(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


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
    events, cur, nested = [], None, 0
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
                events.append(_event(cur))
                cur = None
        elif cur is not None and not nested and name not in cur:
            cur[name] = (params, value)
    return events


def _when(params: dict[str, str], value: str):
    value = value.strip()
    if params.get("VALUE") == "DATE" or len(value) == 8:
        return dt.date(int(value[:4]), int(value[4:6]), int(value[6:8]))
    naive = dt.datetime.strptime(value[:15], "%Y%m%dT%H%M%S")
    if value.endswith("Z"):
        return naive.replace(tzinfo=dt.timezone.utc).astimezone(TZ)
    try:
        zone = ZoneInfo(params["TZID"].strip('"')) if "TZID" in params else TZ
    except (ZoneInfoNotFoundError, ValueError):
        zone = TZ
    return naive.replace(tzinfo=zone).astimezone(TZ)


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

    start = _when(*props["DTSTART"]) if "DTSTART" in props else None
    if "DTEND" in props:
        end = _when(*props["DTEND"])
    elif "DURATION" in props and start is not None:
        end = start + _duration(props["DURATION"][1])
    elif start is not None and not isinstance(start, dt.datetime):
        end = start + dt.timedelta(days=1)
    else:
        end = start
    return {"uid": text("UID"), "summary": text("SUMMARY"), "start": start, "end": end,
            "location": text("LOCATION"), "url": props["URL"][1] if "URL" in props else "",
            "notes": text("DESCRIPTION"), "series": "RRULE" in props}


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
    uid = f"  uid={ev['uid']}" if ev.get("uid", "").startswith(UID_PREFIX) else ""
    return f"{when}  [{ev.get('calendar', '?')}]  {ev['summary']}{extra}{uid}"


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


# --- Touch ID helper ------------------------------------------------------------------------

def _helper() -> str:
    """The Touch ID helper, compiled from gate.swift on first use and whenever the source changes."""
    digest = hashlib.sha256(HELPER_SRC.read_bytes()).hexdigest()
    stamp = HELPER_BIN.with_name(HELPER_BIN.name + ".sha256")
    if not HELPER_BIN.exists() or not stamp.exists() or stamp.read_text().strip() != digest:
        HELPER_BIN.parent.mkdir(parents=True, exist_ok=True)
        build = subprocess.run(["xcrun", "swiftc", "-O", "-o", str(HELPER_BIN), str(HELPER_SRC)],
                               capture_output=True, text=True)
        if build.returncode != 0:
            sys.exit("could not build the Touch ID helper: " + build.stderr.strip()[-400:])
        stamp.write_text(digest + "\n")
    return str(HELPER_BIN)


# --- commands ------------------------------------------------------------------------------

def cmd_status(a) -> None:
    check = subprocess.run([_helper(), "check"], capture_output=True, text=True)
    print((check.stdout or check.stderr).strip())


def cmd_seal(a) -> None:
    if a.from_env:
        vals = _read_env(Path(a.from_env))
        user, pw = vals.get("APPLE_ID", ""), vals.get("APPLE_APP_PASSWORD", "")
    else:
        user = input("Apple ID: ").strip()
        pw = getpass.getpass("App-specific password (hidden): ").strip()
    if not (user and pw):
        sys.exit("nothing to seal: APPLE_ID / APPLE_APP_PASSWORD missing")
    sealed = subprocess.run([_helper(), "seal"], input=json.dumps({"apple_id": user, "password": pw}).encode(),
                            capture_output=True)
    if sealed.returncode != 0:
        sys.exit("sealing failed: " + sealed.stderr.decode(errors="replace").strip())
    print(f"sealed on this Mac for {user}; every use needs Touch ID")


def cmd_calendars(a) -> None:
    dav = DAV({"do": "calendars"})
    for c in dav.calendars():
        print(f"{c.name}: " + ("shared with this Apple ID" if c.shared else "this Apple ID's own calendar"))


def cmd_list(a) -> None:
    first = _day(a.frm) if a.frm else dt.datetime.now(TZ).date()
    last = _day(a.to) if a.to else first + dt.timedelta(days=13)
    if last < first:
        sys.exit("--to lies before --from")
    start = dt.datetime.combine(first, dt.time.min, TZ)
    end = dt.datetime.combine(last + dt.timedelta(days=1), dt.time.min, TZ)
    dav = DAV({"do": "list", "from": first.isoformat(), "to": last.isoformat()})
    cals = [c for c in dav.calendars() if not a.calendar or c.name.casefold() == a.calendar.casefold()]
    if not cals:
        sys.exit(f"no calendar {a.calendar!r}")
    events = [ev for c in cals for ev in dav.events(c, start, end)]
    events.sort(key=lambda ev: _span(ev)[0])
    for ev in events:
        print(_line(ev))
    print(f"{len(events)} event(s) {first:%Y-%m-%d} to {last:%Y-%m-%d} in " + ", ".join(c.name for c in cals))


def cmd_add(a) -> None:
    zone = ZoneInfo(a.tz) if a.tz else TZ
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
            end = start.replace(hour=hour, minute=minute)
        elif a.end:
            end = _moment(a.end, zone)
            if not isinstance(end, dt.datetime):
                sys.exit("--end needs a time, e.g. 11:30")
        else:
            end = start + dt.timedelta(minutes=a.minutes or 60)
        if end <= start:
            sys.exit("--end must lie after --start")
        all_day, window = False, (start, end)
    title = a.title.strip()

    # The helper builds the prompt and the event from exactly these fields.
    dav = DAV({"do": "add", "calendar": a.calendar, "title": title, "all_day": all_day,
               "start": f"{start:%Y%m%d}" if all_day else _utc(start),
               "end": f"{end:%Y%m%d}" if all_day else _utc(end),
               "location": a.location or "", "url": a.url or "", "notes": a.notes or ""})
    cals = dav.calendars()
    target = next((c for c in cals if c.name.casefold() == a.calendar.casefold()), None)
    if target is None:
        sys.exit(f"no calendar {a.calendar!r}; there are: " + ", ".join(c.name for c in cals))

    near = [ev for c in cals for ev in dav.events(c, window[0] - dt.timedelta(hours=12),
                                                   window[1] + dt.timedelta(hours=12))]
    dupes = [ev for ev in near if ev["summary"].strip().casefold() == title.casefold()]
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
    for key, label in (("location", "location"), ("url", "url"), ("notes", "notes")):
        if ev.get(key):
            print(f"   {label}: " + ev[key].replace("\n", " / "))


def cmd_delete(a) -> None:
    if not a.uid.startswith(UID_PREFIX):
        sys.exit(f"refusing: only events this tool wrote (uid {UID_PREFIX}...) can be deleted")
    title = a.title.strip()
    dav = DAV({"do": "delete", "uid": a.uid, "title": title})
    hit = dav.find(a.uid)
    if hit is None:
        sys.exit(f"no event {a.uid} found")
    target, ev = hit
    # The prompt showed the title; delete only if the event really carries it.
    if ev["summary"].strip().casefold() != title.casefold():
        sys.exit(f"the event is called {ev['summary']!r}, not {title!r}; nothing deleted")
    dav.remove(target)
    print("deleted:", _line(ev))


def main() -> None:
    p = argparse.ArgumentParser(description="An iCloud calendar over CalDAV, one Touch ID per step")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="no prompt: Touch ID, Secure Enclave and sealed key present?")
    ps = sub.add_parser("seal", help="seal the Apple ID and app-specific password for this Mac")
    ps.add_argument("--from-env", help="read APPLE_ID / APPLE_APP_PASSWORD from this .env instead of asking")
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
    pa.add_argument("--url")
    pa.add_argument("--notes")
    pa.add_argument("--tz", help="time zone of the given times (default: this Mac's)")
    pa.add_argument("--force", action="store_true", help="write even if the same title is already there")
    pd = sub.add_parser("delete", help="delete an event this tool wrote")
    pd.add_argument("uid")
    pd.add_argument("--title", required=True, help="exact title; shown in the prompt and checked before deleting")
    a = p.parse_args()
    {"status": cmd_status, "seal": cmd_seal, "calendars": cmd_calendars, "list": cmd_list,
     "add": cmd_add, "delete": cmd_delete}[a.cmd](a)


if __name__ == "__main__":
    main()
