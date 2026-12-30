"""DarthRecon command-line interface."""

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from darthrecon import __version__
from darthrecon.evidence import calendar_date
from darthrecon.files import InputError, load_json, write_report
from darthrecon.inventory import MAX_FILE, MAX_SOURCES, Inventory, compare, read_snapshot
from darthrecon.report import render
from darthrecon.scope import Scope

LOG = logging.getLogger("darthrecon")


def parser() -> argparse.ArgumentParser:
    app = argparse.ArgumentParser(
        prog="darthrecon", description="DarthRecon | Passive exposure inventory"
    )
    app.add_argument("--version", action="version", version=f"DarthRecon {__version__}")
    commands = app.add_subparsers(dest="command", required=True)
    snapshot = commands.add_parser("snapshot", help="Build an inventory from local evidence")
    snapshot.add_argument(
        "--scope", type=Path, required=True, help="JSON file with authorized names"
    )
    snapshot.add_argument(
        "--source", action="append", type=Path, default=[], help="Evidence JSON (repeatable)"
    )
    snapshot.add_argument(
        "--hosts", type=Path, help="Import a legacy host list as partial evidence"
    )
    snapshot.add_argument("--as-of", help="Snapshot date in UTC (YYYY-MM-DD), default today")
    snapshot.add_argument("--format", choices=("text", "json", "csv", "html"), default="text")
    comparison = commands.add_parser("compare", help="Compare two JSON snapshots")
    comparison.add_argument("previous", type=Path)
    comparison.add_argument("current", type=Path)
    comparison.add_argument("--format", choices=("text", "json"), default="text")
    for command in (snapshot, comparison):
        command.add_argument(
            "-o", "--output", type=Path, help="Atomically replace this report file"
        )
        command.add_argument(
            "--dry-run", action="store_true", help="Validate inputs and summarize without writing"
        )
        verbosity = command.add_mutually_exclusive_group()
        verbosity.add_argument(
            "-v", "--verbose", action="store_const", dest="level", const=logging.INFO
        )
        verbosity.add_argument("--debug", action="store_const", dest="level", const=logging.DEBUG)
        verbosity.add_argument(
            "-q", "--quiet", action="store_const", dest="level", const=logging.ERROR
        )
    return app


def snapshot_data(args: argparse.Namespace) -> tuple[dict, list[Path], bool]:
    if not args.source and args.hosts is None:
        raise InputError("supply at least one --source or --hosts input")
    if len(args.source) + (args.hosts is not None) > MAX_SOURCES:
        raise InputError("too many sources")
    as_of = calendar_date(args.as_of) if args.as_of else datetime.now(timezone.utc).date()
    inventory = Inventory(Scope.parse(load_json(args.scope, MAX_FILE)), as_of)
    for index, source in enumerate(args.source, start=1):
        LOG.info("Reading evidence source %d of %d", index, len(args.source))
        try:
            inventory.add_source(load_json(source, MAX_FILE))
        except InputError as exc:
            raise InputError(f"source {index}: {exc}") from exc
    inputs = [args.scope, *args.source]
    if args.hosts is not None:
        inventory.add_host_list(args.hosts)
        inputs.append(args.hosts)
    result = inventory.document()
    LOG.debug("Processed %d records across %d sources", inventory.records, len(inventory.sources))
    return result, inputs, any(source.state != "complete" for source in inventory.sources.values())


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    logging.basicConfig(level=args.level or logging.WARNING, format="%(levelname)s %(message)s")
    try:
        if args.command == "snapshot":
            result, inputs, incomplete = snapshot_data(args)
        else:
            inputs = [args.previous, args.current]
            result = compare(*(read_snapshot(path) for path in inputs))
            incomplete = not result["coverage_comparable"]
        if args.dry_run:
            print("Dry run passed input validation.", file=sys.stderr)
        else:
            output = render(result, args.format)
            if args.output:
                write_report(args.output, output, inputs)
            elif args.level != logging.ERROR or args.format != "text":
                sys.stdout.write(output)
        return 3 if incomplete else 0
    except InputError as exc:
        LOG.error("%s", exc)
        return 2
    except (OSError, RuntimeError):
        LOG.error("Unable to read inputs or write the report. Check file paths and permissions.")
        return 2
    except KeyboardInterrupt:
        return 130
