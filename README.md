# calendar-gate

Lets an AI agent such as Claude Code read and write your iCloud calendar on your Mac. Every step needs your Touch ID, and the calendar password never reaches the agent.

So far it runs on one Mac: macOS 27 with Touch ID.

## Why

Calendar tools for AI agents work with a stored password or with the Mac's calendar permission. Once that is set up, the agent can change your calendar whenever it wants, and so can every other program with the same access.

calendar-gate gives the agent a command instead of the password. Each command shows a Touch ID prompt that says what will happen, and only that happens.

## How it works

```
agent --> calendar_gate.py --(declared step)--> calendar-gate helper --(Touch ID)--> Secure Enclave
               ^                                         |
               +-------- answers, never the password ----+--(CalDAV over https)--> iCloud
```

1. `calendar_gate.py` declares one step, for example: add "Dentist" to the calendar "Private" on 5 December, 10:00 to 11:00.
2. The helper builds the Touch ID prompt from that step. macOS then shows a prompt like *calendar-gate is trying to add an event to Private: Sat 5 Dec 10:00-11:00, Dentist.*
3. After your touch, the Secure Enclave opens the sealed password inside the helper. The helper sends the CalDAV requests to iCloud itself.
4. During the session the script may read. The only write the helper allows is the one the prompt named: one new event in the named calendar, built by the helper from the declared fields. A deletion removes only the named event, and only if this tool wrote it and it still has the title from the prompt. Any other request ends the session.
5. When the script ends, the session ends, and the next step needs the next touch.

## What it protects against

- There is no password on disk. The Mac stores a sealed box and a Secure Enclave key that works only on this Mac and only after Touch ID (or your login password when the lid is closed).
- An agent cannot ask for one thing and do another. The prompt is built from the step that will really run. A second write, a write into another calendar or the deletion of another event ends the session.
- The tool never adds attendees, so iCloud sends no invitation mail. It refuses line breaks in titles, notes and links, so nobody can slip an attendee in that way.
- The password goes only to iCloud. The helper talks to iCloud's CalDAV hosts over https and does not follow redirects on its own.

## What it does not protect against

- It does not limit reading. During a session the script can read every calendar the Apple ID sees, and the Calendar app keeps a local copy that any program running as you can read.
- It cannot stop a program that brings its own code. A program running as your user can load the enclave key itself and show its own prompt. The prompt names the program that asks, so touch only when you expect a prompt and it says what you expect.
- It cannot help on a Mac that already runs malware as your user. Touch ID then only decides when the password can be used.

## Requirements

- A Mac with Touch ID
- Xcode or the Command Line Tools, because `xcrun swiftc` builds the helper on first use
- Python 3.9 or later (standard library only)
- An iCloud calendar

## Setup

A separate Apple ID for the agent is the safest setup, because it sees only the calendars you share with it.

1. Create a second Apple ID for the agent. You can also use your own; then the agent sees all your calendars.
2. In the Calendar app, share the calendars the agent may use with that Apple ID and allow it to edit them. Accept the invitation in that account, for example at icloud.com.
3. Sign in to account.apple.com with that Apple ID and create an app-specific password.
4. Seal it on your Mac, in your own terminal. The command asks for the Apple ID and the password at a hidden prompt. Do this yourself, not through the agent.

   ```bash
   python3 calendar_gate.py seal
   ```

5. Check the setup. `status` needs no touch, `calendars` needs one.

   ```bash
   python3 calendar_gate.py status
   python3 calendar_gate.py calendars
   ```

## Usage

```bash
python3 calendar_gate.py list --from 2026-12-01 --to 2026-12-14
python3 calendar_gate.py add "Dentist" --calendar Private --start "2026-12-05 10:00" --minutes 30
python3 calendar_gate.py add "Holiday" --calendar Private --start 2026-12-28 --all-day --end 2027-01-01
python3 calendar_gate.py delete calendar-gate-<uid> --title "Dentist"
```

- `add` refuses a second event with the same title within 12 hours (`--force` writes anyway) and prints overlapping events. It reports `OK` only after it has read the event back from iCloud.
- `delete` only removes events this tool wrote, and only if the title matches.
- Times are in the Mac's time zone unless you pass `--tz`.

## Use with Claude Code

Copy the skill to the place where Claude Code looks for skills and fill in the path of your copy:

```bash
mkdir -p ~/.claude/skills/calendar-gate
sed "s|CALENDAR_GATE|$PWD|g" skill/SKILL.md > ~/.claude/skills/calendar-gate/SKILL.md
```

The skill tells Claude to announce every Touch ID prompt in the chat before it appears, so you can compare the two.

## Tests

```bash
python3 test_calendar_gate.py
```

The tests need neither Touch ID nor iCloud. They build a test version of the helper (no Touch ID, plain http to localhost allowed) next to the normal one and run both against a small fake CalDAV server. They also check that the normal build contains none of these test paths.

## Limits

- It works with iCloud only.
- It sets no alarms. In shared iCloud calendars an alarm belongs to the person who sets it, so one set by the agent's Apple ID would not reach you.
- It works on one Mac. The enclave key cannot leave it, so on a new Mac you seal again.
- The prompts are in English, German or Dutch, following the system language.

## License

MIT
