"""GeoIP lookup wrapper, dùng chung cho toàn bộ detection engine.

Xử lý an toàn khi lookup thất bại (IP nội bộ, IP không có trong DB, chưa có
file .mmdb), luôn trả None thay vì raise lỗi làm sập luồng đăng nhập.

Khi chưa có file GeoLite2-City.mmdb thật (cần tài khoản MaxMind miễn phí,
xem docs/geoip-setup.md), module tự chuyển sang "chế độ mock": vẫn đúng
interface, chỉ nhận diện đúng IP private/reserved + vài IP mẫu công khai,
còn lại trả None (được log như lookup thất bại, không phải lỗi crash).
Khi có file .mmdb thật đặt vào backend/geoip/, code gọi (rules.py, routers)
không cần sửa gì, tự động chuyển qua dùng dữ liệu thật.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import time
from dataclasses import dataclass
from typing import Optional

import geoip2.database
import geoip2.errors

from app.config import get_settings

_LOG_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "logs")
os.makedirs(_LOG_DIR, exist_ok=True)

logger = logging.getLogger("geoip")
if not logger.handlers:  # tránh add handler trùng khi module bị reload (pytest, uvicorn --reload)
    handler = logging.FileHandler(os.path.join(_LOG_DIR, "geoip_lookup_failures.log"), encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

failure_count = 0


@dataclass
class GeoResult:
    country: str | None
    city: str | None
    latitude: float | None
    longitude: float | None


# Vài IP public mẫu để test khi chưa có file .mmdb thật.
_MOCK_LOCATIONS: dict[str, GeoResult] = {
    "8.8.8.8": GeoResult("US", "Mountain View", 37.386, -122.0838),
    "1.1.1.1": GeoResult("AU", "Sydney", -33.8688, 151.2093),
    "203.0.113.10": GeoResult("VN", "Hanoi", 21.03, 105.85),  # TEST-NET-3, dùng làm IP mẫu VN
}

_reader: Optional["geoip2.database.Reader"] = None
_reader_loaded = False


def _get_reader():
    global _reader, _reader_loaded
    if _reader_loaded:
        return _reader
    _reader_loaded = True

    db_path = get_settings().geoip_db_path
    if os.path.exists(db_path):
        try:
            _reader = geoip2.database.Reader(db_path)
            logger.info(f"Đã tải GeoLite2 database thật từ {db_path}")
        except Exception as exc:  # noqa: BLE001 — file hỏng/không đọc được, coi như không có
            logger.warning(f"Không mở được file GeoLite2 tại {db_path}: {exc}")
            _reader = None
    else:
        logger.warning(
            f"Không tìm thấy file GeoLite2 tại {db_path} — dùng chế độ mock (xem docs/geoip-setup.md)"
        )
        _reader = None
    return _reader


def _record_failure(ip: str, reason: str) -> None:
    global failure_count
    failure_count += 1
    logger.warning(f"lookup thất bại ip={ip} reason={reason}")


# Cache kết quả lookup trong thời gian ngắn, cùng 1 IP gọi
# liên tiếp (VD brute force/credential stuffing từ 1 địa chỉ) không phải
# tra file .mmdb lại mỗi lần. reader.city() của geoip2 vốn đã rất nhanh
# (memory-mapped), cache này chủ yếu có giá trị khi sau này đổi sang một
# provider GeoIP qua mạng (HTTP) chậm hơn nhiều.
_CACHE_TTL_SECONDS = 300
# Trần số mục mỗi cache: kẻ xoay vòng hàng chục nghìn IP không làm bộ nhớ tiến trình tăng mãi.
_CACHE_MAX_ENTRIES = 50_000


def _remember(cache: dict, key: str, value) -> None:
    if len(cache) >= _CACHE_MAX_ENTRIES:
        now = time.time()
        for stale in [k for k, (at, _) in cache.items() if now - at >= _CACHE_TTL_SECONDS]:
            del cache[stale]
        if len(cache) >= _CACHE_MAX_ENTRIES:
            cache.clear()
    cache[key] = (time.time(), value)
_lookup_cache: dict[str, tuple[float, Optional[GeoResult]]] = {}


def lookup_ip(ip: str) -> Optional[GeoResult]:
    """Tra vị trí theo IP (có cache TTL). Trả None nếu thất bại, không bao giờ raise."""
    cached = _lookup_cache.get(ip)
    if cached is not None:
        cached_at, cached_result = cached
        if time.time() - cached_at < _CACHE_TTL_SECONDS:
            return cached_result

    result = _lookup_ip_uncached(ip)
    _remember(_lookup_cache, ip, result)
    return result


def _lookup_ip_uncached(ip: str) -> Optional[GeoResult]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        _record_failure(ip, "invalid ip")
        return None

    if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local:
        _record_failure(ip, "private/reserved ip")
        return None

    reader = _get_reader()
    if reader is not None:
        try:
            response = reader.city(ip)
            return GeoResult(
                country=response.country.iso_code,
                city=response.city.name,
                latitude=response.location.latitude,
                longitude=response.location.longitude,
            )
        except geoip2.errors.AddressNotFoundError:
            _record_failure(ip, "not found in GeoLite2 db")
            return None
        except Exception as exc:  # noqa: BLE001 — bất kỳ lỗi thư viện nào cũng không được sập luồng login
            _record_failure(ip, f"geoip2 error: {exc}")
            return None

    # Chế độ mock (chưa có file .mmdb thật)
    if ip in _MOCK_LOCATIONS:
        return _MOCK_LOCATIONS[ip]

    _record_failure(ip, "mock mode: ip khong nam trong tap mau")
    return None


# --- ASN (giai đoạn mở rộng) -------------------------------------------
# File GeoLite2-ASN.mmdb là DB riêng, không nằm trong GeoLite2-City. Thiếu file
# thì lookup_asn() trả None (đặc trưng ASN coi như "không rõ"), không raise.


@dataclass
class AsnResult:
    asn: int
    organization: str | None


_MOCK_ASN: dict[str, AsnResult] = {
    "8.8.8.8": AsnResult(15169, "GOOGLE"),
    "1.1.1.1": AsnResult(13335, "CLOUDFLARENET"),
}

_asn_reader: Optional["geoip2.database.Reader"] = None
_asn_reader_loaded = False
_asn_cache: dict[str, tuple[float, Optional[AsnResult]]] = {}


def _get_asn_reader():
    global _asn_reader, _asn_reader_loaded
    if _asn_reader_loaded:
        return _asn_reader
    _asn_reader_loaded = True

    db_path = get_settings().geoip_asn_db_path
    if os.path.exists(db_path):
        try:
            _asn_reader = geoip2.database.Reader(db_path)
            logger.info(f"Đã tải GeoLite2-ASN database thật từ {db_path}")
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Không mở được file GeoLite2-ASN tại {db_path}: {exc}")
            _asn_reader = None
    else:
        logger.warning(f"Không tìm thấy file GeoLite2-ASN tại {db_path} — lookup_asn() dùng chế độ mock")
        _asn_reader = None
    return _asn_reader


def lookup_asn(ip: str) -> Optional[AsnResult]:
    """Tra ASN theo IP (có cache TTL). Trả None nếu không có dữ liệu, không bao giờ raise."""
    cached = _asn_cache.get(ip)
    if cached is not None:
        cached_at, cached_result = cached
        if time.time() - cached_at < _CACHE_TTL_SECONDS:
            return cached_result

    result = _lookup_asn_uncached(ip)
    _remember(_asn_cache, ip, result)
    return result


def _lookup_asn_uncached(ip: str) -> Optional[AsnResult]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local:
        return None

    reader = _get_asn_reader()
    if reader is not None:
        try:
            response = reader.asn(ip)
            if response.autonomous_system_number is None:
                return None
            return AsnResult(
                asn=int(response.autonomous_system_number),
                organization=response.autonomous_system_organization,
            )
        except geoip2.errors.AddressNotFoundError:
            return None
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"lookup_asn lỗi ip={ip}: {exc}")
            return None

    return _MOCK_ASN.get(ip)
