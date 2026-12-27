#!/usr/bin/env python3
"""Trojan Source guard: fail if a tracked text file contains invisible or bidirectional
control characters (CVE-2021-42574 class), e.g. U+202E RIGHT-TO-LEFT OVERRIDE, zero-width
spaces or Unicode line separators.

Bandit's B613 covers only the Python files it scans; this check covers every tracked text
file - code, tests, documentation and configuration. Use escape sequences such as
"\\u202e" when such a character is needed in source code.

    python3 tools/check_invisible_chars.py        # exit 1 and list offending positions
"""

from __future__ import annotations

import subprocess
import sys
import unicodedata
from pathlib import Path

TEXT_SUFFIXES = {
    ".py", ".md", ".txt", ".toml", ".yml", ".yaml", ".in", ".json", ".jsonl", ".cfg", ".ini", ".alloy", "",
}  # fmt: skip
ALLOWED_CONTROL = {"\t", "\r"}


def is_offending(char: str) -> bool:
    category = unicodedata.category(char)
    if category in {"Cc", "Cf", "Zl", "Zp"}:
        return char not in ALLOWED_CONTROL
    return category == "Zs" and char != " "


def tracked_files() -> list[str]:
    listing = subprocess.run(  # fixed argument list, no shell
        ["git", "ls-files", "-z"],  # noqa: S607 - git from PATH is intended
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8")
    return [name for name in listing.split("\0") if name]


def main() -> int:
    problems = 0
    for name in tracked_files():
        path = Path(name)
        if path.suffix not in TEXT_SUFFIXES or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue  # binary file with a text-like name
        # split("\n") on purpose: str.splitlines() would also split on U+2028/U+0085
        # and hide exactly the characters this check looks for.
        for line_number, line in enumerate(text.split("\n"), start=1):
            for column, char in enumerate(line, start=1):
                if is_offending(char):
                    name_of_char = unicodedata.name(char, "UNNAMED")
                    print(f"{name}:{line_number}:{column}: U+{ord(char):04X} {name_of_char}")
                    problems += 1
    if problems:
        print(f"{problems} invisible/bidirectional character(s) found - use escape sequences instead")
        return 1
    print("No invisible or bidirectional control characters in tracked text files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
