"""Cho phép in tiếng Việt ra console Windows khi stdout bị chuyển hướng (tránh `UnicodeEncodeError`)."""

from __future__ import annotations

import sys


def use_utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError, OSError):  # luồng đã bị thay (pytest, IDE): giữ nguyên
            pass
