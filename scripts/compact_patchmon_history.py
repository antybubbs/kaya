"""Store each unchanged PatchMon package list once in history saved before Kaya compared imports.

Usage: python scripts/compact_patchmon_history.py [--apply]

Without --apply nothing is changed: it reports what would be removed. Take a backup first.
See docs/modules/vulnerability-intelligence.md, "Package history storage".
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apply", action="store_true", help="make the change; without it, only report")
    options = parser.parse_args(arguments)
    from app.db.session import SessionLocal
    from app.services.security_centre_compaction import compact

    with SessionLocal() as db:
        try:
            result = compact(db, apply=options.apply)
        except RuntimeError as exc:
            print(exc, file=sys.stderr)
            return 2
    verb = "Removed" if options.apply else "Would remove"
    print(f"{verb} {result.rows_removed:,} package rows from {result.folded:,} of {result.imports:,} imports on {result.hosts:,} hosts; "
          f"{result.rows_kept:,} rows kept.")
    if not options.apply:
        print("Nothing was changed. Run again with --apply to make the change, after taking a backup.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
