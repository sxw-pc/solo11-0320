"""Offline CLI. Business declines are results; malformed input is an error."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from .domain import COMMANDS
from .store import Invalid, audit, connect, initialize, snapshot, submit


def emit(value):
    print(json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False))


def recording(path):
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
            if not isinstance(item, dict) or set(item) != {"id", "op", "inputs"}:
                raise Invalid("expected id, op and inputs fields")
            yield item
        except ValueError as error:
            raise Invalid(f"{path.name}:{number}: {error}") from error


def apply_file(connection, path):
    results = []
    for command in recording(path):
        outcome = submit(connection, command["id"], command["op"], command["inputs"])
        results.append({"id": command["id"], "op": command["op"], **outcome})
    return {"recording": path.name, "results": results}


def options(argv):
    parser = argparse.ArgumentParser(description="Offline middleware workbench")
    parser.add_argument("--db", type=Path, required=True, help="SQLite database path")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create an empty business database")
    commands.add_parser("snapshot", help="show all persisted business tables")
    commands.add_parser("audit", help="rebuild original commands and compare decisions and state")
    demo = commands.add_parser("demo", help="apply the bundled deterministic recording")
    demo.add_argument("--fixture", default="demo", choices=sorted(
        path.stem for path in Path(__file__).with_name("fixtures").glob("*.jsonl")
    ))
    play = commands.add_parser("play", help="apply an external UTF-8 JSON Lines recording")
    play.add_argument("path", type=Path)
    for name, handler in sorted(COMMANDS.items()):
        command = commands.add_parser(name, help=(handler.__doc__ or "").splitlines()[0])
        command.add_argument("request_id", help="durable idempotency key")
        command.add_argument("inputs", help="JSON object with the operation's inputs")
    return parser.parse_args(argv)


def main(argv=None):
    args = options(argv)
    try:
        if args.command == "audit":
            report = audit(args.db)
            emit(report)
            return 0 if report["verified"] else 1
        if args.command == "snapshot":
            with closing(connect(args.db, existing=True)) as connection:
                connection.execute("BEGIN")
                emit(snapshot(connection))
            return 0
        with closing(connect(args.db)) as connection:
            initialize(connection)
            if args.command == "init":
                result = {"decision": "initialized"}
            elif args.command in ("demo", "play"):
                path = (Path(__file__).with_name("fixtures") / (args.fixture + ".jsonl")
                        if args.command == "demo" else args.path)
                result = apply_file(connection, path)
            else:
                result = submit(connection, args.request_id, args.command, json.loads(args.inputs))
        emit(result)
        return 0
    except (Invalid, ValueError, sqlite3.Error, OSError) as error:
        emit({"error": str(error)})
        return 2


if __name__ == "__main__":
    sys.exit(main())
