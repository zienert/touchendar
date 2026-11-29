# Touchendar

Lets an AI agent such as Claude Code read and write your iCloud calendar on your Mac. Every step needs your Touch ID (on a Mac without Touch ID, your login password), and the calendar password never reaches the agent.

So far it runs on one Mac: macOS 27 with Touch ID.

## Why

Calendar tools for AI agents work with a stored password or with the Mac's calendar permission. Once that is set up, the agent can change your calendar whenever it wants, and so can every other program with the same access.

Touchendar gives the agent a command instead of the password. Each command shows a Touch ID prompt that says what will happen, and only that happens.

## How it works

```
agent --> touchendar.py --(declared step)--> Touchendar helper --(Touch ID)--> Secure Enclave
               ^                                         |
               +-------- answers, never the password ----+--(CalDAV over https)--> iCloud
```

1. `touchendar.py` declares one step, for example: add "Dentist" to the calendar "Private" on 5 December, 10:00 to 11:00.
2. The helper builds the Touch ID prompt from that step and names the Apple ID it will use. macOS then shows a prompt like *Touchendar is trying to use agent@example.com to add an event to Private: Sat 5 Dec 10:00-11:00, Dentist.*
3. After your touch, the Secure Enclave opens the sealed password inside the helper. The helper sends the CalDAV requests to iCloud itself.
4. During the session the script may read. The only write the helper allows is the one the prompt named: one new event in the named calendar, built by the helper from the declared fields. A deletion removes only the named event, and only if this tool wrote it, it has no attendees, and its calendar, start and title still match the prompt. Any other request ends the session.
5. When the script ends, the session ends, and the next step needs the next touch.

## What it protects against

- There is no password on disk. The Mac stores a sealed box and a Secure Enclave key that works only on this Mac and only after Touch ID (or your login password when the lid is closed).
- An agent cannot ask for one thing and do another. The prompt is built from the step that will really run. A second write, a write into another calendar or the deletion of another event ends the session. A calendar name that two calendars share is refused, so the prompt always means one calendar.
- A swapped key shows up. Every prompt names the Apple ID, and the helper checks that the sealed password belongs to it.
- The times in the prompt are the times your devices show. The helper reads the Mac's time zone setting, so an environment variable cannot shift them.
- The tool never adds attendees, so iCloud sends no invitation mail. No field can slip one in, and the helper refuses to delete an event that has attendees, because iCloud could mail them a cancellation.
- The password goes only to iCloud. The helper talks to iCloud's CalDAV hosts over https and does not follow redirects on its own.

## What it does not protect against

- It does not limit reading. During a session the script can read every calendar the Apple ID sees, and the Calendar app keeps a local copy that any program running as you can read.
- It cannot stop an agent that changes files on your Mac. Such an agent can edit `helper.swift` or swap the built helper, and then read the password when you seal it or after your next touch. It can also give its own program the name Touchendar, so the name in the prompt proves nothing. The built helper runs with the hardened runtime, so no code can be injected into it while it runs; its files can still be changed by anything that runs as you.
- Malware that runs as your user can do the same.
- People who share a calendar with the agent's Apple ID see the changes the agent makes there, as with any other change.

## Requirements

- A Mac with Apple silicon or a T2 chip, because the key lives in its Secure Enclave. Touch ID makes each step one tap; a Mac without Touch ID asks for the login password instead.
- Xcode or the Command Line Tools, because `xcrun swiftc` builds the helper on first use
- Python 3.9 or later (standard library only)
- An iCloud calendar

## Setup

A separate Apple ID for the agent is the safest setup, because it sees only the calendars you share with it.

1. Create a second Apple ID for the agent. You can also use your own; then the agent sees all your calendars.
2. In the Calendar app, share the calendars the agent may use with that Apple ID and allow it to edit them. Accept the invitation in that account, for example at icloud.com. Give the shared calendars names that the agent's own calendars do not have.
3. Sign in to account.apple.com with that Apple ID and create an app-specific password.
4. Seal it on your Mac, yourself, in Terminal, not through the agent. First check that nobody changed the code: `git status` should show no changes. The helper then asks for the Apple ID and the password itself; the script never sees them.

   ```bash
   git status
   python3 touchendar.py seal
   ```

5. Check the setup. `status` needs no touch and shows the Apple ID and time zone; `calendars` needs one touch.

   ```bash
   python3 touchendar.py status
   python3 touchendar.py calendars
   ```

## Usage

```bash
python3 touchendar.py list --from 2026-12-01 --to 2026-12-14
python3 touchendar.py add "Dentist" --calendar Private --start "2026-12-05 10:00" --minutes 30
python3 touchendar.py add "Holiday" --calendar Private --start 2026-12-28 --all-day --end 2027-01-01
python3 touchendar.py delete touchendar-3f9c0b... --title "Dentist" --calendar Private --start "2026-12-05 10:00"
```

- `add` refuses a second event with the same title within 12 hours (`--force` writes anyway) and prints overlapping events. It reports `OK` only after it has read the event back from iCloud. While other calendars are shared with the Apple ID, its own calendars need `--own`, because you may not see them.
- `delete` takes the uid, title, calendar and start from the `add` or `list` output. It only removes events this tool wrote, and only if all of them match.
- To move an event, add the new one first (with `--force` if it keeps its title within 12 hours), then delete the old one.
- Times are in the Mac's time zone unless you pass `--tz`. The prompt always shows the Mac's time.
- Titles can have up to 120 characters. Links must start with http or https.

## Use with Claude Code

Copy the skill to the place where Claude Code looks for skills and fill in the path of your copy:

```bash
mkdir -p ~/.claude/skills/touchendar
sed "s|TOUCHENDAR|$PWD|g" skill/SKILL.md > ~/.claude/skills/touchendar/SKILL.md
```

The skill tells Claude to announce every Touch ID prompt in the chat before it appears, so you can compare the two.

## Tests

```bash
python3 test_touchendar.py
```

The tests need neither Touch ID nor iCloud. They build a test version of the helper (no Touch ID, plain http to localhost allowed) and run it against a small fake CalDAV server. They also build the normal helper, check that it contains none of these test paths, and give it only steps it must refuse before any prompt.

## Limits

- It works with iCloud only.
- It sets no alarms. In shared iCloud calendars an alarm belongs to the person who sets it, so one set by the agent's Apple ID would not reach you.
- It works on one Mac. The enclave key cannot leave it, so on a new Mac you seal again.
- The prompts are in English, German or Dutch, following the system language.

## License

MIT
