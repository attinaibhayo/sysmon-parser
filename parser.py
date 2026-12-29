"""Extract key fields from Sysmon Event ID 1 (Process Creation) XML events.

Usage: python parser.py <path-to-sysmon-xml> [--image TEXT] [--user NAME]
                        [--integrity {System,High,Medium,Low,Untrusted}]
                        [--cmdline TEXT ...] [--format {json,jsonl,csv}]

Accepts a single <Event> document or an <Events> wrapper containing several
<Event> elements, with or without the Windows event namespace.

Filters are combined with AND. --image matches the file name of Image
(case-insensitive substring), --user matches User (case-insensitive exact),
--integrity matches IntegrityLevel exactly, and --cmdline matches CommandLine
(case-insensitive substring). --cmdline can be repeated; a record matches if
any of the given texts is found. For a text that starts with '-', use the
--cmdline=TEXT form, because argparse otherwise reads it as an option.

--format selects the output: json (default) prints one JSON array of matching
events; jsonl prints one JSON object per line; csv prints a header row and one
row per event.

--stats prints a JSON summary of the matching events instead of the events:
total count, unique processes and users with counts, and counts by
IntegrityLevel. Filters apply before the summary. --format is ignored with
--stats. This is for quick triage, to understand what's in a file before deep
analysis.
"""

import argparse
import csv
import json
import ntpath
import sys
import xml.etree.ElementTree as ET
from collections import Counter

EVENT_DATA_FIELDS = [
    "UtcTime",
    "Image",
    "CommandLine",
    "User",
    "IntegrityLevel",
    "ParentImage",
    "ParentCommandLine",
    "Hashes",
]

OUTPUT_FIELDS = ["EventID", "Computer"] + EVENT_DATA_FIELDS

INTEGRITY_LEVELS = ["System", "High", "Medium", "Low", "Untrusted"]
OUTPUT_FORMATS = ["json", "jsonl", "csv"]


def parse_event(event):
    """Return a dict of the key fields for one <Event> element."""
    system = event.find("System")
    event_data = event.find("EventData")

    data = {}
    if event_data is not None:
        for item in event_data.findall("Data"):
            name = item.get("Name")
            if name:
                data[name] = item.text or ""

    record = {"EventID": None, "Computer": None}
    if system is not None:
        record["EventID"] = _int_or_text(system.findtext("EventID"))
        record["Computer"] = system.findtext("Computer")

    for field in EVENT_DATA_FIELDS:
        record[field] = data.get(field)

    return record


def _int_or_text(value):
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return value


def _strip_namespaces(root):
    """Drop '{namespace}' prefixes from every tag so lookups use plain names."""
    for elem in root.iter():
        if isinstance(elem.tag, str) and "}" in elem.tag:
            elem.tag = elem.tag.split("}", 1)[1]


def parse_file(path):
    """Parse a Sysmon XML file and return a list of event records."""
    root = ET.parse(path).getroot()
    _strip_namespaces(root)

    if root.tag == "Event":
        events = [root]
    elif root.tag == "Events":
        events = root.findall("Event")
    else:
        raise ValueError(f"unexpected root element <{root.tag}>; expected <Event> or <Events>")

    return [parse_event(e) for e in events]


def filter_records(records, image=None, user=None, integrity=None, cmdlines=None):
    """Return the records matching every filter that was given (AND).

    cmdlines is a list of texts; a record passes that filter if any of them is
    a case-insensitive substring of CommandLine.
    """
    result = []
    for record in records:
        if image is not None:
            name = ntpath.basename(record["Image"] or "")
            if not name or image.lower() not in name.lower():
                continue

        if user is not None:
            if not record["User"] or record["User"].lower() != user.lower():
                continue

        if integrity is not None and record["IntegrityLevel"] != integrity:
            continue

        if cmdlines:
            command_line = record["CommandLine"]
            if not command_line:
                continue
            command_line = command_line.lower()
            if not any(text.lower() in command_line for text in cmdlines):
                continue

        result.append(record)
    return result


def build_arg_parser():
    parser = argparse.ArgumentParser(
        description="Extract key fields from Sysmon Event ID 1 (Process Creation) events as JSON."
    )
    parser.add_argument("path", help="path to a Sysmon XML file")
    parser.add_argument(
        "--image",
        help="match events whose Image file name contains TEXT (case-insensitive)",
    )
    parser.add_argument(
        "--user",
        help="match events whose User equals NAME (case-insensitive), e.g. CONTOSO\\jdoe",
    )
    parser.add_argument(
        "--integrity",
        type=str.capitalize,  # accept 'high' or 'HIGH' as 'High'
        choices=INTEGRITY_LEVELS,
        help="match events with this IntegrityLevel",
    )
    parser.add_argument(
        "--cmdline",
        action="append",
        metavar="TEXT",
        help="match events whose CommandLine contains TEXT (case-insensitive); "
        "repeat to match any of several texts. If TEXT starts with '-', write "
        "--cmdline=TEXT (e.g. --cmdline=-enc)",
    )
    parser.add_argument(
        "--format",
        choices=OUTPUT_FORMATS,
        default="json",
        help="output format: json (array, default), jsonl (one object per line), "
        "or csv (header row plus one row per event)",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="print a JSON summary (total, unique processes and users, counts by "
        "IntegrityLevel) instead of the events; --format is ignored",
    )
    return parser


def compute_stats(records):
    """Summarise records for triage.

    Processes and users are counted by their Image and User values; events
    with those fields missing are left out of those counts. Integrity levels
    count every event, with missing levels under "(missing)".
    """
    images = Counter(r["Image"] for r in records if r["Image"])
    users = Counter(r["User"] for r in records if r["User"])
    levels = Counter(r["IntegrityLevel"] or "(missing)" for r in records)

    known = [lvl for lvl in INTEGRITY_LEVELS if lvl in levels]
    other = sorted(lvl for lvl in levels if lvl not in INTEGRITY_LEVELS)

    return {
        "total_events": len(records),
        "unique_processes": len(images),
        "processes": dict(images.most_common()),
        "unique_users": len(users),
        "users": dict(users.most_common()),
        "events_by_integrity_level": {lvl: levels[lvl] for lvl in known + other},
    }


def write_output(records, fmt, out):
    """Write matching records to out in the requested format."""
    if fmt == "json":
        json.dump(records, out, indent=2)
        out.write("\n")
    elif fmt == "jsonl":
        for record in records:
            out.write(json.dumps(record) + "\n")
    elif fmt == "csv":
        writer = csv.DictWriter(out, fieldnames=OUTPUT_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)
    else:
        raise ValueError(f"unknown format: {fmt}")


def main(argv):
    args = build_arg_parser().parse_args(argv[1:])

    try:
        records = parse_file(args.path)
    except (OSError, ValueError, ET.ParseError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    records = filter_records(
        records,
        image=args.image,
        user=args.user,
        integrity=args.integrity,
        cmdlines=args.cmdline,
    )
    if args.stats:
        json.dump(compute_stats(records), sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        write_output(records, args.format, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
