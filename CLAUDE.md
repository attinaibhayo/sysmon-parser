# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project status

The project is a single script, `parser.py`, at the repository root, with sample inputs in `samples/`. There is no build step, linter, or test suite yet. Update this file when those are added.

## Usage

Run with Python 3 (standard library only):

    python parser.py <path-to-sysmon-xml> [--image TEXT] [--user NAME] [--integrity LEVEL] [--cmdline TEXT ...]

Input can be a single `<Event>` document or an `<Events>` wrapper of several events, with or without the Windows event namespace. `samples/event1.xml`, `event2.xml` and `event3.xml` are single events, and `samples/multi_events.xml` is a wrapper of three.

Filters (all optional, combined with AND):

- `--image TEXT`: `Image` file name contains TEXT, case-insensitive. Matches the file name, not the directory path.
- `--user NAME`: `User` equals NAME, case-insensitive, including the domain prefix (e.g. `CONTOSO\jdoe`).
- `--integrity LEVEL`: `IntegrityLevel` equals LEVEL. Accepts `System`, `High`, `Medium`, `Low` or `Untrusted`, in any letter case.
- `--cmdline TEXT`: `CommandLine` contains TEXT, case-insensitive. Repeat the flag to match any of several texts (e.g. `--cmdline encoded --cmdline -enc`). For a TEXT that starts with `-`, write `--cmdline=-enc`; argparse otherwise treats it as an option and exits with code 2.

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

JSON to stdout. One matching event prints a single object. Zero or several matches print an array, so `[]` means nothing matched.
