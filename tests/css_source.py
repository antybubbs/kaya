"""Read Kaya UI stylesheet sources (frontend/) in a compact, one-line-per-rule form.

Tests assert on the Tailwind sources rather than the minified build, so rule text is
stable across Tailwind upgrades. Whitespace around punctuation and the final
semicolon of each block are removed, so ".a { b: c; }" reads as ".a{b:c}".
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def compact_css(relative_path: str) -> str:
    css = (ROOT / relative_path).read_text(encoding="utf-8")
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    css = re.sub(r"\s*([{};:,])\s*", r"\1", css)
    return css.replace(";}", "}")
