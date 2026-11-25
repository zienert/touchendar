---
name: calendar-gate
description: Read and write the user's iCloud calendar through calendar-gate, with one Touch ID confirmation per step. Use when the user wants an appointment, a call or a deadline in their calendar, or asks what is in it on a given day.
---

# calendar-gate

The calendar is read and written by `python3 CALENDAR_GATE/calendar_gate.py`. Every command except `status` opens one session in the Touch ID helper: the user sees a prompt that names the Apple ID and the step, and the helper performs only that step. The password never reaches you.

## Commands

```bash
python3 CALENDAR_GATE/calendar_gate.py status
python3 CALENDAR_GATE/calendar_gate.py calendars
python3 CALENDAR_GATE/calendar_gate.py list --from 2026-12-01 --to 2026-12-14
python3 CALENDAR_GATE/calendar_gate.py add "Title" --calendar NAME --start "2026-12-05 10:00" --end 10:30 --location "..." --url "https://..." --notes "..."
python3 CALENDAR_GATE/calendar_gate.py add "Title" --calendar NAME --start 2026-12-28 --all-day --end 2027-01-01
python3 CALENDAR_GATE/calendar_gate.py delete calendar-gate-<hex> --title "Title" --calendar NAME --start "2026-12-05 10:00"
```

`status` needs no touch and shows the Apple ID and the Mac's time zone. `list` without dates shows today plus 13 days. `add` without `--end` makes the event 60 minutes long (`--minutes` changes that); for all-day spans `--end` is the last day. Times are in the Mac's time zone unless the source says otherwise (then `--tz`); the prompt always shows the Mac's time.

## How to do it

1. Take title, date, times and links from the source (the mail, the chat, the invitation), not from memory. Read a mail thread to its last message, because appointments move.
2. If it is not clear which calendar to use, ask the user. `calendars` lists them, at the cost of one touch.
3. Right before each command, tell the user in one line that a Touch ID prompt is coming and what it will say: the Apple ID, then for `add` calendar, day, time and title, for `delete` calendar, day, start time and title. Then they can compare. Each command costs one touch, reading included, so do not run `list` just in case. `add` checks for duplicates and overlaps within the same touch.
4. The prompt waits 120 seconds. Without a touch the tool ends with `not confirmed, nothing done`; then ask the user instead of trying again.
5. `add` refuses the same title within 12 hours; use `--force` only if the user wants a duplicate. It prints overlaps; mention a real conflict. It refuses the Apple ID's own calendars while others are shared, unless the user wants `--own`.
6. Report success only after the `OK` line, which comes after the event was read back from iCloud. Then say in one sentence: calendar, day, time.
7. `delete` needs the uid, the title (case does not matter), the calendar and the start, all from the `add` or `list` output. It only works on events this tool wrote and refuses events with attendees.
8. To move an event, add the new one first (with `--force` if it keeps its title within 12 hours), then delete the old one: two touches, and the event is never missing.

## Never

- Never look for the password, ask the user for it or handle it. Never run `seal` for the user; they seal it themselves in Terminal.
- Never run the helper (`~/Library/Caches/calendar-gate/calendar-gate`) directly, never build it yourself, never edit `gate.swift`, never send CalDAV requests yourself and never write code that loads the Secure Enclave key. Each of these goes around the user's consent.
- Never try to add attendees or invitations. The tool does not support them on purpose.
