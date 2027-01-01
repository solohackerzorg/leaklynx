"""Colourful terminal styling for LeakLynx (zero dependencies)."""
from __future__ import annotations

import os
import sys

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

# cyan -> violet -> magenta gradient stops
_GRADIENT = [(0, 229, 255), (124, 77, 255), (255, 64, 180)]


def _lerp(a: tuple, b: tuple, t: float) -> tuple:
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def gradient(text: str, enabled: bool = True) -> str:
    if not enabled or not text:
        return text
    out = []
    n = max(len(text) - 1, 1)
    for i, ch in enumerate(text):
        t = i / n
        if t < 0.5:
            rgb = _lerp(_GRADIENT[0], _GRADIENT[1], t * 2)
        else:
            rgb = _lerp(_GRADIENT[1], _GRADIENT[2], (t - 0.5) * 2)
        out.append(f"\033[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m{ch}")
    return "".join(out) + RESET


def fg(rgb: tuple, text: str, enabled: bool = True, bold: bool = False) -> str:
    if not enabled:
        return text
    return f"{BOLD if bold else ''}\033[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m{text}{RESET}"


COLORS = {
    "critical": (255, 64, 96),
    "high": (255, 122, 64),
    "medium": (255, 200, 64),
    "low": (96, 200, 255),
    "ok": (64, 255, 160),
    "muted": (150, 160, 180),
    "accent": (0, 229, 255),
}

ICONS = {"critical": "🔥", "high": "🚨", "medium": "⚠️", "low": "ℹ️", "ok": "✅"}


def pill(severity: str, enabled: bool = True) -> str:
    label = severity.upper()
    icon = ICONS.get(severity, "•")
    if not enabled:
        return f"[{label}]"
    r, g, b = COLORS.get(severity, COLORS["muted"])
    return f"\033[1m\033[48;2;{r};{g};{b}m\033[38;2;10;10;20m {icon} {label} {RESET}"


def enable_windows_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        kernel32.SetConsoleOutputCP(65001)
    except Exception:
        pass
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    except Exception:
        pass


def colors_enabled(no_color: bool = False) -> bool:
    # NO_COLOR disables colour by presence, even when set to "".
    if no_color or "NO_COLOR" in os.environ:
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    return sys.stdout.isatty()


BANNER_ART = r"""
 ██╗     ███████╗ █████╗ ██╗  ██╗██╗  ██╗   ██╗███╗   ██╗██╗  ██╗
 ██║     ██╔════╝██╔══██╗██║ ██╔╝██║  ╚██╗ ██╔╝████╗  ██║╚██╗██╔╝
 ██║     █████╗  ███████║█████╔╝ ██║   ╚████╔╝ ██╔██╗ ██║ ╚███╔╝
 ██║     ██╔══╝  ██╔══██║██╔═██╗ ██║    ╚██╔╝  ██║╚██╗██║ ██╔██╗
 ███████╗███████╗██║  ██║██║  ██╗███████╗██║   ██║ ╚████║██╔╝ ██╗
 ╚══════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝   ╚═╝  ╚═══╝╚═╝  ╚═╝
"""


def banner(enabled: bool = True) -> str:
    lines = [gradient(line, enabled) for line in BANNER_ART.strip("\n").splitlines()]
    tagline = "👁️  Secrets scanner with the eyes of a lynx  •  API keys • tokens • passwords • private keys"
    author = "by Muhammad Naseer  •  github.com/solohackerzorg"
    lines.append(fg(COLORS["accent"], " " + tagline, enabled, bold=True))
    lines.append(fg(COLORS["muted"], " " + author, enabled))
    return "\n".join(lines)
