# diskscan

[![CI](https://github.com/wang14721529-wq/diskscan/actions/workflows/ci.yml/badge.svg)](https://github.com/wang14721529-wq/diskscan/actions)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

A small, dependency-free, **read-only** disk usage and duplicate-file finder that gives
**correct numbers on Windows**, where naive tools over-count because of junctions and hard links.

## Why

Walking a Windows drive with a plain `os.walk` is wrong in two ways:

| Problem | Example | Effect |
| --- | --- | --- |
| Junctions / symlinks are followed | `C:\Documents and Settings` → `C:\Users` | whole trees counted twice (we saw +167 GB on a 300 GB disk) |
| NTFS hard links counted per path | `WinSxS`, model caches, package stores | usage over-reported |

`diskscan` never follows reparse points (including the scan root itself), de-duplicates hard
links by `(volume, file-id)`, and reports both the **unique** and the **raw** figure so you can
see where a discrepancy comes from.

## Install

```bash
pip install ntfs-diskscan     # once published to PyPI (installs the `diskscan` CLI)
# or from source
pip install .
```

Python 3.9+, no third-party dependencies.

## Usage

```bash
# where did my space go?
diskscan usage C:\ --top 20

# duplicate big files across folders (content-verified by hash)
diskscan dupes D:\ E:\Backup --min-size 200M --exclude D:\Windows

# fast heuristic: same name + same size, no hashing
diskscan dupes D:\ --fast

# machine-readable output
diskscan usage C:\ --json usage.json
```

Sample output:

```
Scan root : C:\Users\me\.cache
Total     : 459.60 MB (unique)  /  459.60 MB (raw, hard links counted per path)
Files     : 2976   Dirs: 1168   Hard-link refs removed: 0

      unique          raw     files  path
   458.65 MB    458.65 MB      2820  C:\Users\me\.cache\models
```

## Safety

`diskscan` only reads metadata (and file contents when verifying duplicates). It never deletes,
moves or modifies anything. Deleting duplicates is intentionally left to you.

## Library use

```python
from diskscan import scan_usage, find_duplicates

res = scan_usage(r"D:\\")
print(res.total.bytes_dedup, res.skipped_reparse)

for g in find_duplicates([r"D:\\"], min_size=500 * 1024**2):
    print(g.wasted, g.paths)
```

## Development

```bash
pip install -e .[dev]
pytest
```

Tests create real junctions and hard links on Windows (no admin rights needed).

## License

MIT
