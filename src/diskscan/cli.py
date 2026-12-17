"""Command line interface: ``diskscan usage`` and ``diskscan dupes``."""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .core import DupGroup, ScanResult, find_duplicates, human, scan_usage


def _parse_size(text: str) -> int:
    """Parse sizes such as ``500``, ``100M``, ``2G``, ``1.5GB``."""
    t = text.strip().upper().rstrip("B")
    mult = 1
    for suffix, m in (("K", 1 << 10), ("M", 1 << 20), ("G", 1 << 30), ("T", 1 << 40)):
        if t.endswith(suffix):
            mult = m
            t = t[:-1]
            break
    try:
        return int(float(t) * mult)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid size: {text!r}") from exc


def _print_usage(res: ScanResult, top: int, limit: int) -> None:
    print(f"Scan root : {res.root}")
    print(f"Total     : {human(res.total.bytes_dedup)} (unique)  /  "
          f"{human(res.total.bytes_raw)} (raw, hard links counted per path)")
    print(f"Files     : {res.total.files}   Dirs: {res.total.dirs}   "
          f"Hard-link refs removed: {res.hardlink_refs}")
    print()
    print(f"{'unique':>12} {'raw':>12} {'files':>9}  path")
    for c in res.children[:limit]:
        print(f"{human(c.bytes_dedup):>12} {human(c.bytes_raw):>12} {c.files:>9}  {c.path}")
    if len(res.children) > limit:
        print(f"... {len(res.children) - limit} more")
    if top and res.top_files:
        print(f"\nLargest {min(top, len(res.top_files))} files:")
        for size, path in res.top_files[:top]:
            print(f"{human(size):>12}  {path}")
    if res.skipped_reparse:
        print(f"\nSkipped {len(res.skipped_reparse)} reparse point(s) (junction/symlink), e.g.:")
        for p in res.skipped_reparse[:5]:
            print(f"  {p}")
    if res.errors:
        print(f"\n{len(res.errors)} path(s) could not be read (permissions?).")


def _print_dupes(groups: List[DupGroup], limit: int) -> None:
    waste = sum(g.wasted for g in groups)
    print(f"{len(groups)} duplicate group(s), reclaimable: {human(waste)}")
    for g in groups[:limit]:
        tag = "verified" if g.verified else "name+size"
        print(f"\n{human(g.size):>12} x{len(g.paths)}  [{tag}]")
        for p in g.paths:
            print(f"             {p}")
    if len(groups) > limit:
        print(f"\n... {len(groups) - limit} more group(s)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="diskscan",
        description="Read-only disk usage and duplicate finder that is safe around "
        "Windows junctions and NTFS hard links.",
    )
    p.add_argument("--version", action="version", version=f"diskscan {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    u = sub.add_parser("usage", help="per-directory disk usage of a path or drive")
    u.add_argument("path", help="directory or drive root, e.g. C:\\ or /home")
    u.add_argument("--top", type=int, default=20, help="show N largest files (0 = none)")
    u.add_argument("--limit", type=int, default=30, help="max child directories to print")
    u.add_argument("--json", metavar="FILE", help="also write full result as JSON")

    d = sub.add_parser("dupes", help="find duplicate large files")
    d.add_argument("paths", nargs="+", help="directories to search")
    d.add_argument("--min-size", type=_parse_size, default=100 << 20,
                   help="minimum file size (default 100M); accepts K/M/G")
    d.add_argument("--fast", action="store_true",
                   help="group by (name, size) only; skips hashing, may over-report")
    d.add_argument("--exclude", action="append", default=[], metavar="DIR",
                   help="directory prefix to skip (repeatable)")
    d.add_argument("--limit", type=int, default=60, help="max groups to print")
    d.add_argument("--json", metavar="FILE", help="also write result as JSON")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "usage":
        res = scan_usage(args.path, top_files=max(args.top, 0))
        _print_usage(res, args.top, args.limit)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(res.to_dict(), fh, ensure_ascii=False, indent=2)
        return 0
    errors: List[str] = []
    groups = find_duplicates(
        args.paths, min_size=args.min_size, by_content=not args.fast,
        exclude_prefixes=args.exclude, errors=errors,
    )
    _print_dupes(groups, args.limit)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(
                [{"size": g.size, "wasted": g.wasted, "verified": g.verified,
                  "paths": g.paths} for g in groups],
                fh, ensure_ascii=False, indent=2,
            )
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
