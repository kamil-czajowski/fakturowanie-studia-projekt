"""Fonts embedded in invoice PDFs and the set of characters they can actually print.

fpdf2 does not fail on a character the font has no glyph for - it logs a warning and draws
nothing. Notes "Rabat: 1中000 PLN" would be stored as entered but printed as
"Rabat: 1000 PLN": the legally binding document would differ from the records. Input
validation therefore accepts only characters that both embedded fonts can render, and the
renderer re-checks every text before drawing it (fail closed).
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from fontTools.ttLib import TTFont

FONTS_DIR = Path(__file__).resolve().parent.parent / "assets" / "fonts"
REGULAR_FONT = "NotoSans-Regular.ttf"
BOLD_FONT = "NotoSans-Bold.ttf"


class UnprintableTextError(ValueError):
    """The text contains characters the invoice fonts cannot render."""


@lru_cache(maxsize=4)
def printable_codepoints(fonts_dir: Path = FONTS_DIR) -> frozenset[int]:
    """Code points with a glyph in *every* embedded font (regular and bold)."""
    covered: set[int] | None = None
    for name in (REGULAR_FONT, BOLD_FONT):
        with TTFont(fonts_dir / name, lazy=True) as font:
            cmap = set(font.getBestCmap())
        covered = cmap if covered is None else covered & cmap
    return frozenset(covered or ())


def unprintable_characters(text: str, fonts_dir: Path = FONTS_DIR) -> list[str]:
    printable = printable_codepoints(fonts_dir)
    return sorted({char for char in text if char != "\n" and ord(char) not in printable})


def ensure_printable(text: str, fonts_dir: Path = FONTS_DIR) -> str:
    if unprintable_characters(text, fonts_dir):
        raise UnprintableTextError("text contains characters that cannot be printed on the invoice")
    return text
