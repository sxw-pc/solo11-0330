"""Operate chunk-repair-quorum against an explicit local database."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from .engine import apply, envelope
from .replay import audit
from .store import connect, initialize, snapshot
from .values import Rejected, parse_json


def plan():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="workbench.sqlite")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    commands.add_parser("demo")
    commands.add_parser("audit")
    show = commands.add_parser("snapshot")
    show.add_argument("table")
    apply_parser = commands.add_parser("apply")
    apply_parser.add_argument("path", help="JSON command or array of commands. Use - for stdin.")
    return parser


def apply_input(database, path):
    data = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8-sig")
    parsed = parse_json(data)
    commands = parsed if isinstance(parsed, list) else [parsed]
    for command in commands:
        envelope(command)
    return [apply(database, command) for command in commands]


def execute(database, args):
    if args.command in ("audit", "snapshot"):
        if args.command == "audit":
            result = audit(database)
            return result, 0 if result["verified"] else 1
        return snapshot(database, args.table), 0
    initialize(database)
    if args.command == "init":
        return {"status": "initialized"}, 0
    if args.command == "demo":
        fixture = Path(__file__).resolve().parent.parent / "fixtures" / "demo.json"
        return apply_input(database, fixture), 0
    return apply_input(database, args.path), 0


def main():
    args = plan().parse_args()
    try:
        path = Path(args.db).resolve()
        mode = "ro" if args.command in ("audit", "snapshot") else "rwc"
        with closing(sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True,
                                     isolation_level=None)) as database:
            database.row_factory = sqlite3.Row
            database.execute("PRAGMA foreign_keys = ON")
            result, status = execute(database, args)
    except Rejected as error:
        result, status = error.result, 2
    except (ValueError, OSError, sqlite3.Error) as error:
        result, status = {"status": "command_error", "message": str(error)}, 2
    print(json.dumps(result, ensure_ascii=True, indent=2, sort_keys=True))
    return status


if __name__ == "__main__":
    sys.exit(main())
