"""Giả lập impossible travel: đăng nhập thành công từ Việt Nam rồi ngay sau đó từ Úc.

Cần backend bật `TRUST_FORWARDED_FOR=true`. Khi đổi IP, không dùng dải dành cho tài liệu
(vd 203.0.113.0/24) vì GeoLite2 không có dữ liệu cho các dải này.

Ví dụ: python impossible_travel.py --target user001 --password Demo@12345
"""

from __future__ import annotations

import argparse
import time

import httpx
from common import add_common_args, make_client

IP_A = "14.161.1.1"  # vị trí quen của tài khoản demo (TP.HCM); 8.8.8.8 là datacenter nên tự nó đã bị xác thực thêm
IP_B = "203.119.101.100"


def _login_with_ip(client: httpx.Client, base_url: str, username: str, password: str, fake_ip: str) -> httpx.Response:
    return client.post(
        f"{base_url}/login",
        json={"username": username, "password": password},
        headers={"X-Forwarded-For": fake_ip},
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--password", required=True, help="Mật khẩu ĐÚNG của tài khoản")
    parser.add_argument("--ip-a", default=IP_A)
    parser.add_argument("--ip-b", default=IP_B)
    add_common_args(parser)
    args = parser.parse_args()

    print(f"[impossible_travel] Đăng nhập '{args.target}' từ {args.ip_a}, rồi ngay sau đó từ {args.ip_b}...")
    with make_client(args) as client:  # IP nguồn đặt riêng cho từng lần (--ip-a/--ip-b)
        r1 = _login_with_ip(client, args.base_url, args.target, args.password, args.ip_a)
        print(f"  lần 1 (IP {args.ip_a}): HTTP {r1.status_code}")
        time.sleep(args.delay)

        r2 = _login_with_ip(client, args.base_url, args.target, args.password, args.ip_b)
        print(f"  lần 2 (IP {args.ip_b}): HTTP {r2.status_code}")

    print("[impossible_travel] Xong. Kiểm tra dashboard -> alert 'impossible_travel' + đường nối trên bản đồ.")
    print("Nếu KHÔNG thấy alert: kiểm tra .env có TRUST_FORWARDED_FOR=true và backend đã restart sau khi đổi chưa.")


if __name__ == "__main__":
    main()
