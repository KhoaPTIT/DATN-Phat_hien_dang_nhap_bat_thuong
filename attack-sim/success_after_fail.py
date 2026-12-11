"""Giả lập chuỗi đăng nhập sai rồi đúng ngay sau đó (luật `success_after_failures`: ít nhất 5 lần sai trong 10 phút).

Ví dụ: python success_after_fail.py --target user001 --correct-password Demo@12345
"""

from __future__ import annotations

import argparse
import time

from common import add_common_args, make_client

DEFAULT_FAIL_COUNT = 5  # bằng min_fails của luật success_after_failures


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="Username")
    parser.add_argument("--correct-password", required=True, help="Mật khẩu ĐÚNG của tài khoản")
    parser.add_argument("--fail-count", type=int, default=DEFAULT_FAIL_COUNT)
    add_common_args(parser, default_source_ip="203.0.113.30")  # TEST-NET-3 (RFC 5737)
    args = parser.parse_args()

    print(f"[success_after_fail] {args.fail_count} lần sai rồi 1 lần đúng cho '{args.target}'...")
    with make_client(args) as client:
        for i in range(1, args.fail_count + 1):
            client.post(f"{args.base_url}/login", json={"username": args.target, "password": f"sai-{i}"})
            print(f"  fail {i}/{args.fail_count}")
            time.sleep(args.delay)

        response = client.post(
            f"{args.base_url}/login",
            json={"username": args.target, "password": args.correct_password},
        )
        print(f"  đăng nhập ĐÚNG: HTTP {response.status_code} -> {response.json()}")

    print("[success_after_fail] Xong. Lần đúng phải bị bắt xác thực thêm (step_up_required, luật success_after_failures) + cảnh báo trên dashboard.")


if __name__ == "__main__":
    main()
