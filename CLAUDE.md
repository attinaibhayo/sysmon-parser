# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project status

The project is a single script, `parser.py`, at the repository root, with sample inputs in `samples/`. There is no build step, linter, or test suite yet. Update this file when those are added.

## Usage

Run with Python 3 (standard library only):

    python parser.py <path-to-sysmon-xml> [--image TEXT] [--user NAME] [--integrity LEVEL] [--cmdline TEXT ...] [--format {json,jsonl,csv}] [--stats]

With `--stats`, the output is a JSON summary of the matching events instead of the events: total count, unique processes (Image) and users with counts, and counts by IntegrityLevel. Filters apply first, and `--format` is ignored. This stats feature is for quick triage to understand what's in a file before deep analysis.

Input can be a single `<Event>` document or an `<Events>` wrapper of several events, with or without the Windows event namespace. `samples/event1.xml`, `event2.xml` and `event3.xml` are single events, and `samples/multi_events.xml` is a wrapper of three.

Filters (all optional, combined with AND):

- `--image TEXT`: `Image` file name contains TEXT, case-insensitive. Matches the file name, not the directory path.
- `--user NAME`: `User` equals NAME, case-insensitive, including the domain prefix (e.g. `CONTOSO\jdoe`).
- `--integrity LEVEL`: `IntegrityLevel` equals LEVEL. Accepts `System`, `High`, `Medium`, `Low` or `Untrusted`, in any letter case.
- `--cmdline TEXT`: `CommandLine` contains TEXT, case-insensitive. Repeat the flag to match any of several texts (e.g. `--cmdline encoded --cmdline=-enc`). For a TEXT that starts with `-`, write `--cmdline=-enc`; argparse otherwise treats it as an option and exits with code 2.

## Project goal

This is a Sysmon XML parser. The goal is to build a Python tool that extracts key fields from Sysmon Event ID 1 (Process Creation) events.

## Key fields to extract

- EventID
- UtcTime
- Image (process path)
- CommandLine
- User
- IntegrityLevel
- ParentImage
- ParentCommandLine
- Computer
- Hashes

## Output format

Output goes to stdout in the format chosen by `--format`:

- `json` (default): one JSON array of matching events. No match prints `[]`, even for a single event.
- `jsonl`: one JSON object per line. No match prints nothing.
- `csv`: a header row (`OUTPUT_FIELDS`), then one row per event. No match prints the header only.

## Architecture decisions

- **XML parsing with `xml.etree.ElementTree`.** Standard library only, so no install step. Namespaces are stripped from every tag right after parsing (`_strip_namespaces`), so lookups use plain names. This lets `<Event>` and `<Events>` roots work with or without the Windows event namespace.
- **Root detection by name.** `<Event>` is one event, `<Events>` is a wrapper, and any other root raises an error. Don't add a guess-based fallback; an error is clearer than silently returning nothing.
- **Fields read by the `Name` attribute** of `EventData/Data`, not by position, because Sysmon versions add and reorder fields. Missing fields become `null`.
- **Output is produced by `write_output(records, fmt, stream)`**, which handles all three formats. `json` is always an array, so consumers can rely on one shape. Keep format logic in that function.
- **Filters are ANDed across flags.** Within `--cmdline`, repeated values are ORed. `filter_records()` takes the flag values as arguments and skips a filter when its argument is `None`.
- **`--image` matches the file name** of `Image` (via `ntpath.basename`), not the full path, so `powershell` finds PowerShell whatever its directory.
- **Substring matching for `--cmdline`** is deliberately loose. It does not match PowerShell's `-e`/`-ec` abbreviations of `-EncodedCommand`.
- **Exit codes:** 0 success; 1 for a missing file, parse error or unknown root; 2 for bad arguments (argparse).
