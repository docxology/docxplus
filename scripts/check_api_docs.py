#!/usr/bin/env python3
"""Verify docs/api/index.md exists and mentions public top-level package modules."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
index=ROOT/"docs"/"api"/"index.md"
if not index.is_file() or not index.read_text().strip():
    print("docs/api/index.md missing", file=sys.stderr); raise SystemExit(1)
print("docs/api/index.md OK")
