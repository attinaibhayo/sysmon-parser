# HANDOFF

Status snapshot of the Sysmon Event ID 1 parser. Repo: https://github.com/attinaibhayo/sysmon-parser (public, `main`, commit `d8ef9ff`).

## What we built

`parser.py`, a single-file Python script that reads a Sysmon XML file and prints the key fields of each Process Creation (Event ID 1) event as JSON:

- EventID, Computer
- UtcTime, Image, CommandLine, User, IntegrityLevel
- ParentImage, ParentCommandLine, Hashes

Supporting files:
- `CLAUDE.md`: guidance for future Claude Code sessions (project goal, fields, usage, output format).
- `samples/`: synthetic Sysmon events for testing.
  - `event1.xml`: `whoami /all` run from `cmd.exe`.
  - `event2.xml`: `cmd.exe` spawning `powershell.exe` with `Get-Process`.
  - `event3.xml`: `WINWORD.EXE` launching an encoded PowerShell command. The encoded text decodes to a harmless `Write-Host` and `Get-Date`.
  - `multi_events.xml`: the three events wrapped in an `<Events>` root.
- `HANDOFF.md`: this file.

## How to use it

Requires Python 3. No third-party packages.

```
python parser.py <path-to-sysmon-xml> [--image TEXT] [--user NAME] [--integrity LEVEL] [--cmdline TEXT ...] [--format {json,jsonl,csv}] [--stats]
```

Examples:

```
python parser.py samples/multi_events.xml
python parser.py samples/multi_events.xml --image powershell
python parser.py samples/multi_events.xml --user "CONTOSO\asmith"
python parser.py samples/multi_events.xml --integrity Medium
python parser.py samples/multi_events.xml --cmdline=-enc
python parser.py samples/multi_events.xml --cmdline encoded --cmdline=-enc
python parser.py samples/multi_events.xml --format jsonl
python parser.py samples/multi_events.xml --format csv > events.csv
python parser.py samples/multi_events.xml --stats
```

Filters:
- `--image TEXT`: file name of `Image` contains TEXT, case-insensitive.
- `--user NAME`: `User` equals NAME, case-insensitive, including the domain.
- `--integrity LEVEL`: exact match on `System`, `High`, `Medium`, `Low` or `Untrusted`, in any case.
- `--cmdline TEXT`: `CommandLine` contains TEXT, case-insensitive. Repeatable; any match counts.

Output format (`--format`, default `json`):
- `json`: one JSON array of matching events. No match prints `[]`.
- `jsonl`: one JSON object per line, for streaming or piping. No match prints nothing.
- `csv`: a header row, then one row per event. No match prints the header only.

Exit codes: 0 on success, 1 for a missing file, parse error or unknown root element, 2 for bad arguments.

## What's left to do

- **No automated tests.** Everything so far was checked by running the script against `samples/` and comparing counts by hand. A small test suite that runs these cases would make changes safer.
- **Short PowerShell flags are not matched.** `--cmdline` is a substring match, so `-enc` finds `-Enc` and `-EncodedCommand`, but not the abbreviations `-e` or `-ec`. Matching those needs a pattern such as `-e\s`, which is noisier.
- **Values starting with `-` must use `=`.** Write `--cmdline=-enc`. A separate `--cmdline -enc` makes argparse read `-enc` as an option. The fix would be to rewrite the arguments before argparse sees them.
- **Hashes in `samples/` are not real.** They are generated from placeholder strings. The two PowerShell events share one hash, as they would on a real machine.
- **Not committed:** `HANDOFF.md` has not been committed or pushed yet.

## Decisions and why

- **Standard library only** (`xml.etree.ElementTree`, `argparse`, `json`, `ntpath`). There is nothing to install, so the script runs anywhere Python 3 does.
- **Namespace stripped before lookup.** Real Sysmon exports carry the Windows event namespace, but hand-built or trimmed files often don't. Stripping it makes both forms behave the same. An earlier version looked only for the namespaced tags and silently returned `[]` for a wrapper without the namespace.
- **Root detection, not a guess.** `<Event>` is a single event, `<Events>` is a wrapper, and any other root is an error. An error is clearer than returning nothing.
- **Fields read by `Name` attribute, not position.** Sysmon versions add and reorder `Data` elements, so position would silently break.
- **Missing fields are `null`.** A partial event still produces output, and filters skip it safely.
- **JSON default is always an array.** The `--format json` default prints an array even for one event, so consumers always parse the same shape. This replaced an earlier rule that printed a bare object for one match.
- **Three formats, with `jsonl` for streaming.** `json` suits a single document, `jsonl` suits line-by-line tools, and `csv` suits spreadsheets. CSV uses the `csv` module, so commas and quotes in command lines are escaped.
- **Filters combine with AND, values within `--cmdline` combine with OR.** This is the natural reading of "match these conditions" and of "match either of these texts".
- **`--image` matches the file name, not the full path.** `--image powershell` should find PowerShell regardless of directory. A full-path match would also hit directory names such as `Windows`.
- **`--user` is an exact match.** The domain prefix is included because `CONTOSO\jdoe` and `jdoe` on another domain are different accounts.
- **`--integrity` takes a fixed list and normalises case.** argparse rejects typos, and `medium` works. `Untrusted` is included because Sysmon can report it, even though it wasn't in the original list.
- **Substring matching for `--cmdline`.** It's simple and predictable. The cost is a few false positives, which the help text and CLAUDE.md note.
- **Samples are synthetic.** Real endpoint data would need to be scrubbed, and synthetic data can be shared publicly.
- **Public GitHub repo.** You chose public. The samples contain no real hosts or users, but anyone can read the code.
- **Commit author.** The commit is authored by `attinaibhayo <saurabshresthanewar@gmail.com>`, set in the repo's local git config. The global git config is unchanged.
