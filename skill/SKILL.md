---
name: calendar-gate
description: Read and write the user's iCloud calendar through calendar-gate, with one Touch ID confirmation per step. Use when the user wants an appointment, a call or a deadline in their calendar, or asks what is in it on a given day.
---

# calendar-gate

The calendar is read and written by `python3 CALENDAR_GATE/calendar_gate.py`. Every command except `status` opens one session in the Touch ID helper: the user sees a prompt that names the step, and the helper performs only that step. The password never reaches you.

## Commands

```bash
python3 CALENDAR_GATE/calendar_gate.py status
python3 CALENDAR_GATE/calendar_gate.py calendars
python3 CALENDAR_GATE/calendar_gate.py list --from 2026-12-01 --to 2026-12-14
python3 CALENDAR_GATE/calendar_gate.py add "Title" --calendar NAME --start "2026-12-05 10:00" --end 10:30 --location "..." --url "https://..." --notes "..."
python3 CALENDAR_GATE/calendar_gate.py add "Title" --calendar NAME --start 2026-12-28 --all-day --end 2027-01-01
python3 CALENDAR_GATE/calendar_gate.py delete calendar-gate-<hex> --title "exact title"
```

`status` needs no touch. `list` without dates shows today plus 13 days. `add` without `--end` makes the event 60 minutes long (`--minutes` changes that); for all-day spans `--end` is the last day. Times are in the Mac's time zone unless the source says otherwise (then `--tz`).

## How to do it

1. Take title, date, times and links from the source (the mail, the chat, the invitation), not from memory. Read a mail thread to its last message, because appointments move.
2. If it is not clear which calendar to use, ask the user. `calendars` lists them, at the cost of one touch.
3. Right before each command, tell the user in one line that a Touch ID prompt is coming and what it will say, so they can compare. Each command costs one touch, reading included, so do not run `list` just in case. `add` checks for duplicates and overlaps within the same touch.
4. The prompt waits 120 seconds. Without a touch the tool ends with `not confirmed, nothing done`; then ask the user instead of trying again.
5. `add` refuses the same title within 12 hours; use `--force` only if the user wants a duplicate. It prints overlaps; mention a real conflict.
6. Report success only after the `OK` line, which comes after the event was read back from iCloud. Then say in one sentence: calendar, day, time.
7. Moving an event is `delete` with its uid and exact title (both are in the `add` and `list` output), then `add`: two touches. `delete` only works on events this tool wrote.

## Never

- Never look for the password, ask the user for it or handle it. The user seals it with `calendar_gate.py seal` in their own terminal.
- Never run the helper (`~/Library/Caches/calendar-gate/calendar-gate`) directly, never send CalDAV requests yourself and never write code that loads the Secure Enclave key. Each of these goes around the user's consent.
- Never try to add attendees or invitations. The tool does not support them on purpose.
