"""Tham số và hàm dùng chung cho các script giả lập tấn công; chạy bằng venv của backend."""

from __future__ import annotations

import argparse
import sys

import httpx

# 127.0.0.1: Windows thử IPv6 trước, chậm thêm ~2 s mỗi kết nối.
DEFAULT_BASE_URL = "http://127.0.0.1:8000"
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError, OSError):
        pass
DEFAULT_DELAY_SECONDS = 0.4


# UA trình duyệt làm mặc định vì UA của httpx khớp luật `scripted_client`;
# dùng `--tool-ua` để trình diễn phát hiện client kịch bản.
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"


def add_common_args(parser: argparse.ArgumentParser, default_source_ip: str | None = None) -> None:
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Địa chỉ backend")
    # IP giả qua X-Forwarded-For (cần TRUST_FORWARDED_FOR=true), nếu không khoá theo IP
    # sẽ khoá luôn máy người trình bày.
    parser.add_argument("--source-ip", default=default_source_ip, help="IP nguồn giả lập (mặc định %(default)s)")
    parser.add_argument("--tool-ua", action="store_true", help="gửi User-Agent mặc định của httpx (công cụ tự động) thay vì trình duyệt")
    parser.add_argument(
        "--delay",
        type=float,
        default=DEFAULT_DELAY_SECONDS,
        help="Giây nghỉ giữa mỗi request — chỉnh tốc độ demo (mặc định %(default)s)",
    )


def make_client(args: argparse.Namespace) -> httpx.Client:
    headers = {} if args.tool_ua else {"user-agent": BROWSER_UA}
    if args.source_ip:
        headers["x-forwarded-for"] = args.source_ip
    return httpx.Client(timeout=10.0, headers=headers)
