#!/usr/bin/env python3
"""Offline tests for calendar_gate.py and the request gate in the Touch ID helper.

No Touch ID, no iCloud. Builds gate.swift twice into a temporary folder: once as in normal use,
once with -D CALENDAR_GATE_SELFTEST (no Touch ID, key and prompt language from the environment,
plain http to 127.0.0.1 and localhost allowed). A small fake CalDAV server stands in for iCloud.
The tests drive calendar_gate.py and the helper directly. Nothing touches a sealed key, the
installed helper or a real calendar.

  python3 test_calendar_gate.py
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import http.server
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import types
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
USER, PASSWORD = "agent@example.test", "pw-for-tests"
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
FAILURES: list[str] = []


def check(ok: bool, what: str) -> None:
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        FAILURES.append(what)


# --- fake CalDAV server ---------------------------------------------------------------------

class State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.log: list[tuple[str, str, dict, bytes]] = []
        self.etag = 0
        self.cals = {
            "private": {"name": "Private", "shared": True, "comps": ["VEVENT"], "events": {}},
            "work": {"name": "Work", "shared": True, "comps": ["VEVENT"], "events": {}},
            "own": {"name": "Own", "shared": False, "comps": ["VEVENT"], "events": {}},
            "reminders": {"name": "Reminders", "shared": False, "comps": ["VTODO"], "events": {}},
        }
        self.store("work", "seed-1.ics", "\r\n".join([
            "BEGIN:VCALENDAR", "VERSION:2.0", "BEGIN:VEVENT", "UID:seed-1", "SUMMARY:Existing meeting",
            "DTSTART:20261207T090000Z", "DTEND:20261207T100000Z", "END:VEVENT", "END:VCALENDAR", ""]))

    def store(self, cal: str, name: str, text: str) -> str:
        self.etag += 1
        tag = f'"{self.etag}"'
        self.cals[cal]["events"][name] = (tag, text)
        return tag

    def writes(self) -> list[tuple[str, str]]:
        return [(m, p) for m, p, _, _ in self.log if m in ("PUT", "DELETE")]


STATE = State()
NS = 'xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:cs="http://calendarserver.org/ns/"'


def multistatus(responses: list[str]) -> bytes:
    return f'<?xml version="1.0" encoding="utf-8"?><d:multistatus {NS}>{"".join(responses)}</d:multistatus>'.encode()


def response(href: str, props: str) -> str:
    return (f"<d:response><d:href>{href}</d:href><d:propstat><d:prop>{props}</d:prop>"
            "<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>")


def cal_props(cal: dict) -> str:
    shared = "<cs:shared/>" if cal["shared"] else ""
    comps = "".join(f'<c:comp name="{c}"/>' for c in cal["comps"])
    return (f"<d:displayname>{cal['name']}</d:displayname><d:resourcetype><d:collection/><c:calendar/>{shared}"
            f"</d:resourcetype><c:supported-calendar-component-set>{comps}</c:supported-calendar-component-set>")


class Fake(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args) -> None:
        pass

    def _send(self, status: int, body: bytes = b"", headers: dict | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _begin(self) -> bool:
        size = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(size) if size else b""
        with STATE.lock:
            STATE.log.append((self.command, self.path, dict(self.headers), body))
        if self.headers.get("Authorization") != AUTH:
            self._send(401, b"", {"WWW-Authenticate": 'Basic realm="test"'})
            return False
        return True

    def _parts(self) -> list[str]:
        return [p for p in self.path.split("?")[0].split("/") if p]

    def do_PROPFIND(self) -> None:
        if not self._begin():
            return
        port = self.server.server_address[1]
        parts = self._parts()
        if not parts:  # like iCloud bouncing the first request
            return self._send(301, b"", {"Location": "/dav/"})
        if parts == ["dav"]:
            return self._send(207, multistatus([response(
                "/dav/", "<d:current-user-principal><d:href>/123/principal/</d:href></d:current-user-principal>")]))
        if parts == ["123", "principal"]:
            home = f"http://localhost:{port}/123/calendars/"  # another host name, as with iCloud's partitions
            return self._send(207, multistatus([response(
                "/123/principal/", f"<c:calendar-home-set><d:href>{home}</d:href></c:calendar-home-set>")]))
        if parts == ["123", "calendars"]:
            rows = [response("/123/calendars/", "<d:resourcetype><d:collection/></d:resourcetype>")]
            rows += [response(f"/123/calendars/{key}/", cal_props(cal)) for key, cal in STATE.cals.items()]
            return self._send(207, multistatus(rows))
        if len(parts) == 3 and parts[:2] == ["123", "calendars"] and parts[2] in STATE.cals:
            return self._send(207, multistatus([response(self.path, cal_props(STATE.cals[parts[2]]))]))
        self._send(404)

    def do_REPORT(self) -> None:
        if not self._begin():
            return
        parts = self._parts()
        cal = STATE.cals.get(parts[2]) if len(parts) == 3 else None
        if cal is None:
            return self._send(404)
        rows = [response(f"/123/calendars/{parts[2]}/{name}",
                         f"<d:getetag>{tag}</d:getetag><c:calendar-data>{escape(text)}</c:calendar-data>")
                for name, (tag, text) in cal["events"].items()]
        self._send(207, multistatus(rows))

    def _event(self):
        parts = self._parts()
        if len(parts) != 4 or parts[2] not in STATE.cals:
            return None, None
        return parts[2], parts[3]

    def do_PUT(self) -> None:
        if not self._begin():
            return
        cal, name = self._event()
        if cal is None:
            return self._send(404)
        if self.headers.get("If-None-Match") == "*" and name in STATE.cals[cal]["events"]:
            return self._send(412)
        with STATE.lock:
            tag = STATE.store(cal, name, STATE.log[-1][3].decode())
        self._send(201, b"", {"ETag": tag})

    def do_GET(self) -> None:
        if not self._begin():
            return
        cal, name = self._event()
        hit = STATE.cals[cal]["events"].get(name) if cal else None
        if hit is None:
            return self._send(404)
        self._send(200, hit[1].encode(), {"ETag": hit[0], "Content-Type": "text/calendar; charset=utf-8"})

    def do_DELETE(self) -> None:
        if not self._begin():
            return
        cal, name = self._event()
        hit = STATE.cals[cal]["events"].get(name) if cal else None
        if hit is None:
            return self._send(404)
        if self.headers.get("If-Match") not in (None, hit[0]):
            return self._send(412)
        with STATE.lock:
            del STATE.cals[cal]["events"][name]
        self._send(204)


# --- builds ---------------------------------------------------------------------------------

def build(out: Path, *flags: str) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    done = subprocess.run(["xcrun", "swiftc", "-O", *flags, "-o", str(out), str(HERE / "gate.swift")],
                          capture_output=True, text=True)
    if done.returncode != 0:
        sys.exit("build failed: " + done.stderr[-2000:])
    return out


# --- running calendar_gate.py and the helper ------------------------------------------------

def load_tool(helper: Path, port: int) -> tuple[types.ModuleType, list]:
    spec = importlib.util.spec_from_file_location("calendar_gate_under_test", HERE / "calendar_gate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT_URL = f"http://127.0.0.1:{port}/"
    module._helper = lambda: str(helper)
    started: list = []

    def popen(*args, **kwargs):
        proc = subprocess.Popen(*args, **kwargs)
        started.append(proc)
        return proc

    module.subprocess = types.SimpleNamespace(Popen=popen, PIPE=subprocess.PIPE, run=subprocess.run)
    return module, started


def run(module, started: list, *argv: str) -> tuple[str, str]:
    """Runs one command; returns (stdout, exit message or "")."""
    out, message = io.StringIO(), ""
    sys.argv = ["calendar_gate.py", *argv]
    with contextlib.redirect_stdout(out):
        try:
            module.main()
        except SystemExit as stop:
            message = "" if stop.code in (None, 0) else str(stop.code)
    for proc in started:  # in real use the script ends here, which ends the session
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        proc.wait(timeout=15)
    started.clear()
    return out.getvalue(), message


def session(helper: Path, step: dict, requests: list[dict], lang: str = "en") -> tuple[dict | None, list[dict], int]:
    env = dict(os.environ, CALENDAR_GATE_SELFTEST_LANG=lang)
    proc = subprocess.Popen([str(helper), "session", json.dumps(step)], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    ready, answers = proc.stdout.readline(), []
    if ready:
        for req in requests:
            try:
                proc.stdin.write((json.dumps(req) + "\n").encode())
                proc.stdin.flush()
            except BrokenPipeError:
                break
            line = proc.stdout.readline()
            if not line:
                break
            answers.append(json.loads(line))
        with contextlib.suppress(BrokenPipeError):
            proc.stdin.close()
    code = proc.wait(timeout=30)
    return (json.loads(ready) if ready else None), answers, code


def event_text(cal: str, uid: str) -> str:
    return STATE.cals[cal]["events"].get(uid + ".ics", (None, ""))[1]


# --- tests ----------------------------------------------------------------------------------

def main() -> None:
    os.environ["CALENDAR_GATE_SELFTEST_PAYLOAD"] = json.dumps({"apple_id": USER, "password": PASSWORD})
    os.environ["CALENDAR_GATE_SELFTEST_LANG"] = "en"
    os.environ["TZ"] = "Europe/Berlin"
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    base = f"http://localhost:{port}/123/calendars"

    with tempfile.TemporaryDirectory() as tmp:
        normal = build(Path(tmp) / "normal" / "calendar-gate")
        helper = build(Path(tmp) / "test" / "calendar-gate", "-D", "CALENDAR_GATE_SELFTEST")

        # The normal build: no way to print the key, no test doors.
        usage = subprocess.run([str(normal), "open", "x"], capture_output=True)
        check(usage.returncode == 2 and usage.stdout == b"", "normal helper: unknown commands print nothing")
        strings = subprocess.run(["strings", str(normal)], capture_output=True, text=True).stdout
        check("CALENDAR_GATE_SELFTEST" not in strings and "127.0.0.1" not in strings,
              "normal helper: no test key source and no local hosts compiled in")
        bad = subprocess.run([str(normal), "session", json.dumps({"do": "add", "calendar": "Private", "title": "x",
                              "start": "20261205T090000Z", "end": "20261205T100000Z", "url": "https://a.test/\nX"})],
                             capture_output=True)
        check(bad.returncode == 6 and bad.stdout == b"", "normal helper: a bad step ends before any prompt")

        tool, started = load_tool(helper, port)

        out, err = run(tool, started, "calendars")
        check(not err and "Private: shared with this Apple ID" in out and "Work: shared with this Apple ID" in out
              and "Own: this Apple ID's own calendar" in out and "Reminders" not in out,
              "calendars lists what the Apple ID sees")
        hops = [(m, p) for m, p, _, _ in STATE.log[:2]]
        check(hops == [("PROPFIND", "/"), ("PROPFIND", "/dav/")], "a redirect is followed by the script, hop by hop")
        check(all(h.get("Authorization") == AUTH for _, _, h, _ in STATE.log), "every request carries the sealed key")

        title = "Dentist, check-up; part 1"
        out, err = run(tool, started, "add", title, "--calendar", "Private", "--start", "2026-12-05 10:00",
                       "--minutes", "30", "--location", "Practice", "--url", "https://example.test/a?b=1",
                       "--notes", "Line 1\nLine 2")
        check(not err and f"OK Sat 2026-12-05 10:00-10:30  [Private]  {title}" in out, "add writes and reads back")
        uid = out.split("uid=")[-1].split()[0] if "uid=" in out else ""
        text = event_text("private", uid)
        check(uid.startswith("calendar-gate-") and "SUMMARY:Dentist\\, check-up\\; part 1" in text
              and "DTSTART:20261205T090000Z" in text and "DTEND:20261205T093000Z" in text
              and "DESCRIPTION:Line 1\\nLine 2" in text and "URL:https://example.test/a?b=1" in text,
              "the helper builds the event from the declared fields")
        check(not any(x in text for x in ("ATTENDEE", "ORGANIZER", "VALARM")), "no invitations, no alarms")
        put = [h for m, p, h, _ in STATE.log if m == "PUT"]
        check(len(put) == 1 and put[0].get("If-None-Match") == "*", "one PUT, never overwriting")

        writes = len(STATE.writes())
        out, err = run(tool, started, "add", title, "--calendar", "Private", "--start", "2026-12-05 11:00")
        check("nothing written" in err and len(STATE.writes()) == writes, "same title within 12 hours is refused")

        out, err = run(tool, started, "add", "New meeting", "--calendar", "Work", "--start", "2026-12-07 10:30")
        check(not err and "overlaps:" in out and "Existing meeting" in out, "overlaps are reported")

        out, err = run(tool, started, "add", "Holiday", "--calendar", "Work", "--start", "2026-12-28", "--all-day",
                       "--end", "2027-01-01")
        holiday = out.split("uid=")[-1].split()[0] if "uid=" in out else ""
        text = event_text("work", holiday)
        check(not err and "DTSTART;VALUE=DATE:20261228" in text and "DTEND;VALUE=DATE:20270102" in text
              and "TRANSP:TRANSPARENT" in text, "all-day spans end the day after the last day")

        writes = len(STATE.writes())
        out, err = run(tool, started, "add", "Lost", "--calendar", "Nowhere", "--start", "2026-12-09 10:00")
        check("no calendar 'Nowhere'" in err and len(STATE.writes()) == writes, "an unknown calendar is refused")

        out, err = run(tool, started, "list", "--from", "2026-12-01", "--to", "2026-12-31")
        check(not err and title in out and "Holiday" in out and "Existing meeting" in out, "list shows the events")

        writes = len(STATE.writes())
        out, err = run(tool, started, "delete", uid, "--title", "Wrong title")
        check("nothing deleted" in err and len(STATE.writes()) == writes, "delete with a wrong title is refused")

        out, err = run(tool, started, "delete", uid, "--title", title.lower())
        dels = [h for m, p, h, _ in STATE.log if m == "DELETE"]
        check(not err and "deleted:" in out and not event_text("private", uid) and dels and dels[-1].get("If-Match"),
              "delete removes the event, guarded by its ETag")

        before = len(STATE.log)
        out, err = run(tool, started, "add", "Link", "--calendar", "Private", "--start", "2026-12-10 10:00",
                       "--url", "https://example.test/x\r\nATTENDEE:mailto:someone@example.test")
        check("refused before the prompt" in err and len(STATE.log) == before,
              "a line break in a field cannot smuggle in an invitation")

        # The prompt, in the three languages it knows.
        add = {"do": "add", "calendar": "Private", "title": "Gate", "start": "20261211T090000Z",
               "end": "20261211T100000Z", "all_day": False}
        year = "" if dt.date.today().year == 2026 else " 2026"
        for lang, expected in [("en", f"add an event to Private: Fri 11 Dec{year} 10:00-11:00, Gate"),
                               ("de", f"einen Termin in Private einzutragen: Fr 11. Dez{year} 10:00-11:00, Gate"),
                               ("nl", f"een afspraak in Private te zetten: vr 11 dec{year} 10:00-11:00, Gate")]:
            ready, _, _ = session(helper, add, [], lang)
            check(ready is not None and ready.get("prompt") == expected, f"the prompt shows the step ({lang})")

        # The gate itself, driven directly as a hostile caller would.
        writes = len(STATE.writes())
        for name, req in [
            ("a plain PUT", {"method": "PUT", "url": f"{base}/private/x.ics", "body": "BEGIN:VCALENDAR"}),
            ("a plain DELETE", {"method": "DELETE", "url": f"{base}/work/seed-1.ics"}),
            ("a request to another host", {"method": "GET", "url": "http://example.com/"}),
            ("a delete in an add session", {"op": "delete", "url": f"{base}/work/seed-1.ics"}),
            ("an unknown request", {"op": "upload"}),
        ]:
            _, answers, code = session(helper, add, [req])
            check(code == 5 and answers and answers[0].get("error", "").startswith("refused"), f"refused: {name}")
        check(len(STATE.writes()) == writes, "none of the refused requests reached the server")

        _, answers, code = session(helper, add, [{"op": "create", "calendar": f"{base}/work/"}])
        check(code == 5 and len(STATE.writes()) == writes, "refused: writing into another calendar than the prompt named")

        _, answers, code = session(helper, add, [{"op": "create", "calendar": f"{base}/private/"},
                                                {"op": "create", "calendar": f"{base}/private/"}])
        check(len(answers) == 2 and answers[0].get("status") == 201 and "error" in answers[1] and code == 5
              and len(STATE.writes()) == writes + 1, "one touch allows exactly one write")
        gate_uid = answers[0].get("uid", "")

        delete = {"do": "delete", "uid": gate_uid, "title": "Gate"}
        _, answers, code = session(helper, delete, [{"op": "create", "calendar": f"{base}/private/"}])
        check(code == 5, "refused: a new event in a delete session")
        other = "calendar-gate-" + "0" * 32
        _, answers, code = session(helper, delete, [{"op": "delete", "url": f"{base}/private/{other}.ics"}])
        check(code == 5 and event_text("private", gate_uid), "refused: deleting another event than the prompt named")
        _, answers, code = session(helper, {"do": "delete", "uid": gate_uid, "title": "Other"},
                                   [{"op": "delete", "url": f"{base}/private/{gate_uid}.ics"}])
        check(code == 5 and event_text("private", gate_uid), "refused: deleting under a title the event does not carry")
        _, answers, code = session(helper, delete, [{"op": "delete", "url": f"{base}/private/{gate_uid}.ics"}])
        check(code == 0 and answers and answers[0].get("status") == 204 and not event_text("private", gate_uid),
              "the declared deletion goes through")

        before = len(STATE.log)
        _, answers, code = session(helper, {"do": "calendars"}, [{
            "method": "PROPFIND", "url": f"{base}/", "body": "<x/>",
            "headers": {"Depth": "1", "Authorization": "Basic bm9wZQ==", "X-Extra": "1"}}])
        sent = STATE.log[before][2] if len(STATE.log) > before else {}
        check(code == 0 and sent.get("Authorization") == AUTH and "X-Extra" not in sent and sent.get("Depth") == "1",
              "callers cannot set their own credentials or extra headers")

        for name, step in [
            ("a direction mark in the title", dict(add, title="Gate‮")),
            ("a delete without a tool uid", {"do": "delete", "uid": "seed-1", "title": "Existing meeting"}),
            ("an end before the start", dict(add, end="20261211T080000Z")),
            ("a loose date format", dict(add, start="2026-12-11T09:00:00Z")),
        ]:
            ready, _, code = session(helper, step, [])
            check(ready is None and code == 6, f"refused before the prompt: {name}")

    server.shutdown()
    print(f"\n{len(FAILURES)} failed" if FAILURES else "\nall passed")
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
