"""Core scanning logic for diskscan.

Design rules (learned the hard way on Windows):

* Never follow reparse points (junctions / symlinks / mount points) -- a naive
  ``os.walk`` follows junctions such as ``C:\\Documents and Settings -> C:\\Users``
  and counts the same bytes twice.
* The *root* of a scan is checked for being a reparse point too.
* NTFS hard links (WinSxS, model caches ...) are de-duplicated by
  ``(st_dev, st_ino)``.  ``os.stat`` is used instead of ``DirEntry.stat``
  because the latter reports ``st_ino == 0`` on Windows for some Python
  versions, which would make every file collide.
* Everything is read-only.
"""
from __future__ import annotations

import hashlib
import heapq
import os
import stat as stat_mod
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

FILE_ATTRIBUTE_REPARSE_POINT = 0x400

# Files that are huge but not "user data" (Windows).
SYSTEM_FILES = {"pagefile.sys", "swapfile.sys", "hiberfil.sys", "dumpstack.log.tmp"}


def human(n: float) -> str:
    """Format a byte count, e.g. ``1536 -> '1.50 KB'``."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.2f} {unit}"
        n /= 1024.0
    return f"{n:.2f} TB"  # pragma: no cover


def is_reparse(st: os.stat_result, path: Optional[str] = None) -> bool:
    """True for junctions, symlinks and other reparse points."""
    if stat_mod.S_ISLNK(st.st_mode):
        return True
    if getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    if path is not None and os.path.islink(path):
        return True
    return False


def _lstat(path: str) -> Optional[os.stat_result]:
    try:
        return os.stat(path, follow_symlinks=False)
    except OSError:
        return None


@dataclass
class DirUsage:
    """Size information for one directory."""

    path: str
    bytes_raw: int = 0  # every path counted (hard links counted per link)
    bytes_dedup: int = 0  # each physical file counted once
    files: int = 0
    dirs: int = 0


@dataclass
class ScanResult:
    root: str
    total: DirUsage
    children: List[DirUsage] = field(default_factory=list)
    top_files: List[Tuple[int, str]] = field(default_factory=list)
    skipped_reparse: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    hardlink_refs: int = 0  # extra references removed by de-duplication

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "bytes_raw": self.total.bytes_raw,
            "bytes_dedup": self.total.bytes_dedup,
            "files": self.total.files,
            "dirs": self.total.dirs,
            "hardlink_refs": self.hardlink_refs,
            "children": [
                {
                    "path": c.path,
                    "bytes_raw": c.bytes_raw,
                    "bytes_dedup": c.bytes_dedup,
                    "files": c.files,
                    "dirs": c.dirs,
                }
                for c in self.children
            ],
            "top_files": [{"size": s, "path": p} for s, p in self.top_files],
            "skipped_reparse": self.skipped_reparse,
            "errors": self.errors,
        }


def scan_usage(
    root: str,
    top_files: int = 50,
    skip_system_files: bool = True,
    on_child_done: Optional[Callable[[DirUsage], None]] = None,
) -> ScanResult:
    """Scan ``root`` and report per-child-directory disk usage.

    Reparse points are skipped (and listed), hard links are de-duplicated.
    """
    root = os.path.abspath(root)
    result = ScanResult(root=root, total=DirUsage(path=root))
    rst = _lstat(root)
    if rst is None:
        result.errors.append(f"cannot stat root: {root}")
        return result
    if is_reparse(rst, root):
        result.skipped_reparse.append(root)
        return result

    seen: Set[Tuple[int, int]] = set()
    heap: List[Tuple[int, str]] = []

    def walk(path: str, usage: DirUsage) -> None:
        try:
            it = os.scandir(path)
        except OSError as exc:
            result.errors.append(f"{path}: {exc.strerror or exc}")
            return
        with it:
            for entry in it:
                st = _lstat(entry.path)
                if st is None:
                    continue
                if is_reparse(st, entry.path):
                    result.skipped_reparse.append(entry.path)
                    continue
                if stat_mod.S_ISDIR(st.st_mode):
                    usage.dirs += 1
                    walk(entry.path, usage)
                    continue
                if skip_system_files and entry.name.lower() in SYSTEM_FILES:
                    continue
                size = st.st_size
                usage.files += 1
                usage.bytes_raw += size
                key = (st.st_dev, st.st_ino)
                if st.st_ino and key in seen:
                    result.hardlink_refs += 1
                else:
                    if st.st_ino:
                        seen.add(key)
                    usage.bytes_dedup += size
                    if top_files:
                        item = (size, entry.path)
                        if len(heap) < top_files:
                            heapq.heappush(heap, item)
                        elif size > heap[0][0]:
                            heapq.heapreplace(heap, item)

    # Files directly under root are accounted for under a pseudo child "<files>".
    loose = DirUsage(path=os.path.join(root, "<files in root>"))
    try:
        entries = list(os.scandir(root))
    except OSError as exc:
        result.errors.append(f"{root}: {exc.strerror or exc}")
        return result

    for entry in sorted(entries, key=lambda e: e.name.lower()):
        st = _lstat(entry.path)
        if st is None:
            continue
        if is_reparse(st, entry.path):
            result.skipped_reparse.append(entry.path)
            continue
        if stat_mod.S_ISDIR(st.st_mode):
            child = DirUsage(path=entry.path)
            walk(entry.path, child)
            result.children.append(child)
            if on_child_done:
                on_child_done(child)
        else:
            if skip_system_files and entry.name.lower() in SYSTEM_FILES:
                continue
            loose.files += 1
            loose.bytes_raw += st.st_size
            key = (st.st_dev, st.st_ino)
            if st.st_ino and key in seen:
                result.hardlink_refs += 1
            else:
                if st.st_ino:
                    seen.add(key)
                loose.bytes_dedup += st.st_size
                if top_files:
                    item = (st.st_size, entry.path)
                    if len(heap) < top_files:
                        heapq.heappush(heap, item)
                    elif st.st_size > heap[0][0]:
                        heapq.heapreplace(heap, item)
    if loose.files:
        result.children.append(loose)

    result.children.sort(key=lambda c: -c.bytes_dedup)
    for c in result.children:
        result.total.bytes_raw += c.bytes_raw
        result.total.bytes_dedup += c.bytes_dedup
        result.total.files += c.files
        result.total.dirs += c.dirs + (0 if c is loose else 1)
    result.top_files = sorted(heap, reverse=True)
    return result


# --------------------------------------------------------------------------
# Duplicate finder
# --------------------------------------------------------------------------

@dataclass
class DupGroup:
    size: int
    paths: List[str]
    verified: bool = False  # True when content hashes were compared

    @property
    def wasted(self) -> int:
        return self.size * (len(self.paths) - 1)


def _hash_file(path: str, chunk: int = 1 << 20, limit: Optional[int] = None) -> str:
    h = hashlib.blake2b(digest_size=16)
    read = 0
    with open(path, "rb") as fh:
        while True:
            want = chunk if limit is None else min(chunk, limit - read)
            if want <= 0:
                break
            buf = fh.read(want)
            if not buf:
                break
            h.update(buf)
            read += len(buf)
    return h.hexdigest()


def iter_files(
    roots: Iterable[str],
    exclude_prefixes: Iterable[str] = (),
    errors: Optional[List[str]] = None,
):
    """Yield ``(path, stat)`` for regular files, never following reparse points."""
    excl = tuple(os.path.normcase(os.path.abspath(p)) for p in exclude_prefixes)
    for root in roots:
        root = os.path.abspath(root)
        rst = _lstat(root)
        if rst is None or is_reparse(rst, root):
            continue
        stack = [root]
        while stack:
            cur = stack.pop()
            if excl and os.path.normcase(cur).startswith(excl):
                continue
            try:
                it = os.scandir(cur)
            except OSError as exc:
                if errors is not None:
                    errors.append(f"{cur}: {exc.strerror or exc}")
                continue
            with it:
                for entry in it:
                    st = _lstat(entry.path)
                    if st is None or is_reparse(st, entry.path):
                        continue
                    if stat_mod.S_ISDIR(st.st_mode):
                        stack.append(entry.path)
                    elif stat_mod.S_ISREG(st.st_mode):
                        yield entry.path, st


def find_duplicates(
    roots: Iterable[str],
    min_size: int = 100 * 1024 * 1024,
    by_content: bool = True,
    exclude_prefixes: Iterable[str] = (),
    errors: Optional[List[str]] = None,
) -> List[DupGroup]:
    """Find duplicate large files.

    Candidates are grouped by size first.  With ``by_content`` (default) a
    group is confirmed by hashing -- first the leading 1 MiB, then the whole
    file -- so same-size-but-different files are never reported.  Without it,
    files are grouped by ``(lower-case name, size)`` which is much faster but
    only a heuristic.  Hard links to the same physical file are *not* treated
    as duplicates because they occupy no extra space.
    """
    by_size: Dict[int, List[Tuple[str, Tuple[int, int]]]] = defaultdict(list)
    for path, st in iter_files(roots, exclude_prefixes, errors):
        if st.st_size >= min_size:
            by_size[st.st_size].append((path, (st.st_dev, st.st_ino)))

    groups: List[DupGroup] = []
    for size, items in by_size.items():
        # drop extra hard links of the same physical file
        uniq: Dict[Tuple[int, int], str] = {}
        for path, key in items:
            if key[1] and key in uniq:
                continue
            uniq[key if key[1] else (0, id(path))] = path
        paths = list(uniq.values())
        if len(paths) < 2:
            continue
        if not by_content:
            by_name: Dict[str, List[str]] = defaultdict(list)
            for p in paths:
                by_name[os.path.basename(p).lower()].append(p)
            for same in by_name.values():
                if len(same) > 1:
                    groups.append(DupGroup(size, sorted(same), verified=False))
            continue
        # stage 1: head hash; stage 2: full hash
        buckets: Dict[str, List[str]] = defaultdict(list)
        for p in paths:
            try:
                buckets[_hash_file(p, limit=1 << 20)].append(p)
            except OSError as exc:
                if errors is not None:
                    errors.append(f"{p}: {exc.strerror or exc}")
        for cand in buckets.values():
            if len(cand) < 2:
                continue
            full: Dict[str, List[str]] = defaultdict(list)
            for p in cand:
                try:
                    full[_hash_file(p)].append(p)
                except OSError as exc:
                    if errors is not None:
                        errors.append(f"{p}: {exc.strerror or exc}")
            for same in full.values():
                if len(same) > 1:
                    groups.append(DupGroup(size, sorted(same), verified=True))
    groups.sort(key=lambda g: -g.wasted)
    return groups
