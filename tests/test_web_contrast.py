"""WCAG contrast guard for the dark console palette.

Every text/surface pair the console actually uses must clear 4.5:1, and
non-text indicators (focus, chart series, control boundaries) 3:1. A palette
change that regresses this fails here instead of in someone's eyes.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CSS = (ROOT / "oculi/web/static/styles.css").read_text()
BLOCK = CSS[CSS.index('[data-mode="dark"]{'):]
BLOCK = BLOCK[:BLOCK.index("\n}")]
VARS = {k.lstrip("-"): v for k, v in
        re.findall(r"(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})", BLOCK)}

TEXT_PAIRS = [
    ("text", "bg"), ("text", "surface"), ("text", "surface-2"),
    ("text", "surface-3"), ("text-2", "surface"), ("text-2", "surface-2"),
    ("muted", "surface-2"), ("muted", "surface-3"),
    ("faint", "surface-2"), ("faint", "surface-3"),
    ("primary-text", "surface-2"), ("primary-text", "primary-soft"),
    ("success", "surface-2"), ("success", "success-soft"),
    ("warn", "surface-2"), ("warn", "warn-soft"),
    ("danger", "surface-2"), ("danger", "danger-soft"),
    ("crit", "surface-2"), ("high", "surface-2"), ("med", "surface-2"),
    ("low", "surface-2"), ("info", "surface-2"),
]
NON_TEXT_PAIRS = [
    ("border-strong", "surface-2"), ("primary", "surface"),
    ("primary", "surface-2"), ("chart-0", "surface"),
    ("chart-1", "surface"), ("chart-2", "surface"),
    ("chart-3", "surface"), ("chart-4", "surface"),
    ("chart-5", "surface"),
]


def _lum(hex_value: str) -> float:
    channels = [int(hex_value[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    channels = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
                for v in channels]
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def ratio(fg: str, bg: str) -> float:
    high, low = sorted((_lum(VARS[fg]), _lum(VARS[bg])), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_text_pairs_meet_aa():
    failures = [(fg, bg, round(ratio(fg, bg), 2))
                for fg, bg in TEXT_PAIRS if ratio(fg, bg) < 4.5]
    assert not failures, f"text contrast below 4.5:1: {failures}"


def test_non_text_indicators_meet_aa():
    failures = [(fg, bg, round(ratio(fg, bg), 2))
                for fg, bg in NON_TEXT_PAIRS if ratio(fg, bg) < 3.0]
    assert not failures, f"non-text contrast below 3:1: {failures}"


# Colour-vision deficiency: severity colours must stay apart by lightness
# when hue collapses (Machado 2009 simulation matrices).
_DEUTAN = [[0.367322, 0.860646, -0.227968],
           [0.280085, 0.672501, 0.047413],
           [-0.011820, 0.042940, 0.968881]]
_PROTAN = [[0.152286, 1.052583, -0.204868],
           [0.114503, 0.786281, 0.099216],
           [-0.003882, -0.048116, 1.051998]]


def _linear(hex_value: str) -> list[float]:
    channels = [int(hex_value[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    return [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
            for v in channels]


def _simulated(hex_value: str, matrix) -> float:
    rgb = _linear(hex_value)
    out = [sum(k * v for k, v in zip(row, rgb)) for row in matrix]
    return 0.2126 * out[0] + 0.7152 * out[1] + 0.0722 * out[2]


def _pair(a: float, b: float) -> float:
    high, low = sorted((a, b), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_severity_colours_stay_apart_under_cvd():
    import itertools
    severity = ["crit", "high", "med", "low", "info"]
    worst = 99.0
    for a, b in itertools.combinations(severity, 2):
        worst = min(worst, _pair(_lum(VARS[a]), _lum(VARS[b])))
        for matrix in (_DEUTAN, _PROTAN):
            worst = min(worst, _pair(_simulated(VARS[a], matrix),
                                    _simulated(VARS[b], matrix)))
    assert worst >= 1.15, f"severity colours collapse under CVD: {worst:.2f}"
