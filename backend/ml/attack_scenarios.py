"""9 kịch bản tấn công mô phỏng, chỉ đặc tả chuỗi lần thử; mỗi kịch bản nhắm vào ngưỡng của một luật cụ thể.

Dùng IP công khai đã kiểm tra GeoIP/ASN.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
FIREFOX_UA = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"
EDGE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edg/120.0.0.0 Safari/537.36"
SAFARI_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
MOBILE_UA = "Mozilla/5.0 (Linux; Android 14; SM-S911B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
CURL_UA = "curl/8.7.1"
DEVICE_POOL = (CHROME_UA, FIREFOX_UA, EDGE_UA, SAFARI_UA, MOBILE_UA)

# GeoIP/ASN đã kiểm tra bằng app.detection.geoip.lookup_ip/lookup_asn.
HANOI_FPT_IP = "210.245.88.1"  # FPT Telecom, ASN 18403, VN/Hanoi (21.0184, 105.8461), IP "nhà" của nạn nhân mẫu
HCMC_VNPT_IP = "14.169.1.1"  # VNPT Corp, ASN 45899, VN/Ho Chi Minh City (10.822, 106.6257), cùng nước, khác ASN/thành phố
HUE_VIETTEL_IP = "203.113.128.1"  # Viettel Group, ASN 7552, VN (16.1667, 107.8333), cùng nước, ASN thứ 3 (đủ hiếm)
HUE_VNPT_IP = "203.162.4.190"  # VNPT Corp, ASN 45899, VN (16.1667, 107.8333), trùng ASN với HCMC_VNPT_IP, khác city
GOOGLE_US_IP = "8.8.8.8"  # Google, ASN 15169, US (37.751, -97.822)
LEVEL3_US_IP = "4.2.2.2"  # Level 3, ASN 3356, US/Greenville (34.8017, -82.3925)
ALIBABA_CN_IP = "223.5.5.5"  # Alibaba, ASN 45102, CN/Hangzhou (30.2943, 120.1663)
ZENLAYER_CN_IP = "114.114.114.114"  # Zenlayer, ASN 21859, CN (34.7732, 113.722)
CLOUDFLARE_IP = "1.1.1.1"  # Cloudflare, ASN 13335, không có city/country (geo rỗng), có ASN
QUAD9_IP = "9.9.9.9"  # Quad9, ASN 19281, không có city/country, có ASN
# Botnet: nhiều IP công khai thuộc các ASN khác nhau.
BOTNET_IPS = (GOOGLE_US_IP, LEVEL3_US_IP, ALIBABA_CN_IP, ZENLAYER_CN_IP, CLOUDFLARE_IP, QUAD9_IP, HCMC_VNPT_IP, HUE_VIETTEL_IP)


@dataclass(frozen=True)
class AttemptSpec:
    """Một lần thử. `username` có thể không tồn tại. `offset_s`: giây kể từ mốc bắt đầu (âm với bước BASELINE)."""

    username: str
    success: bool
    ip: str
    offset_s: float
    user_agent: str = CHROME_UA
    is_attack_step: bool = True  # False = bước BASELINE, không tính vào thứ tự bước phát hiện


@dataclass(frozen=True)
class ScenarioSpec:
    id: str
    title: str
    description: str
    rule_hint: str  # mã luật (hoặc "hybrid_ml") kỳ vọng bắt được, chỉ để đối chiếu
    victim_usernames: tuple[str, ...]  # tài khoản phải tạo trước khi phát lại
    attempts: tuple[AttemptSpec, ...]
    expect_detectable: bool = True  # False = kịch bản cố ý khó, "miss" không phải lỗi runner

    @property
    def attack_attempts(self) -> tuple[AttemptSpec, ...]:
        return tuple(a for a in self.attempts if a.is_attack_step)


def _spray_usernames(n: int) -> tuple[str, ...]:
    return tuple(f"victim_spray_{i:02d}" for i in range(n))


def _stuffing_usernames(n: int) -> tuple[str, ...]:
    return tuple(f"victim_stuffing_{i:02d}" for i in range(n))


def _baseline(usernames: Sequence[str], ip: str, *, count: int = 10, hour_offset_s: float = 10 * 3600) -> tuple[AttemptSpec, ...]:
    """`count` lần thành công bình thường, cách nhau ~1 ngày, trước mốc tấn công.

    Bắt buộc cho mọi kịch bản: tài khoản chưa có lịch sử sẽ bị mô hình địa lý-thời gian báo chỉ vì là lần đầu.
    """
    return tuple(
        AttemptSpec(username=u, success=True, ip=ip, offset_s=-(count - i) * 86400 + hour_offset_s, user_agent=CHROME_UA, is_attack_step=False)
        for u in usernames
        for i in range(count)
    )


def build_slow_password_spray(rng) -> ScenarioSpec:
    """Nhắm `password_spray_slow`: 1 IP thử 18 tài khoản, mỗi tài khoản sai 1 lần, cách nhau ~25 phút (≈ 7,5 giờ < 24h),
    đủ chậm để không chạm `credential_stuffing` (10 lần sai trong 300 giây).
    """
    usernames = _spray_usernames(18)
    baseline = _baseline(usernames, HANOI_FPT_IP, count=6)  # 6 lần đủ tạo thói quen, không phải trọng tâm đo
    attack = tuple(
        AttemptSpec(username=u, success=False, ip=HUE_VIETTEL_IP, offset_s=i * 25 * 60, user_agent=CHROME_UA)
        for i, u in enumerate(usernames)
    )
    return ScenarioSpec(
        id="slow_password_spray", title="Rải mật khẩu chậm",
        description="1 IP thử 18 tài khoản khác nhau, đúng 1 lần sai mỗi tài khoản, cách nhau ~25 phút trong ~7,5 giờ.",
        rule_hint="password_spray_slow", victim_usernames=usernames, attempts=baseline + attack,
    )


def build_distributed_botnet(rng) -> ScenarioSpec:
    """Nhắm `distributed_bruteforce`: 1 tài khoản bị 8 IP thuộc nhiều ASN thử sai, mỗi IP 1 lần, trong ~40 phút."""
    victim = "victim_botnet"
    baseline = _baseline((victim,), HANOI_FPT_IP)
    attack = tuple(
        AttemptSpec(username=victim, success=False, ip=ip, offset_s=i * 5 * 60, user_agent=rng.choice(DEVICE_POOL))
        for i, ip in enumerate(BOTNET_IPS)
    )
    return ScenarioSpec(
        id="distributed_botnet", title="Botnet phân tán vào một tài khoản",
        description="8 IP thật khác nhau (nhiều ASN — mô phỏng botnet), mỗi IP 1 lần sai vào CÙNG một tài khoản, dồn trong ~40 phút.",
        rule_hint="distributed_bruteforce", victim_usernames=(victim,), attempts=baseline + attack,
    )


def build_same_country_proxy(rng) -> ScenarioSpec:
    """Nạn nhân ở Hà Nội (FPT); kẻ tấn công dùng proxy Việt Nam khác ASN (Viettel) để né tín hiệu đổi quốc gia.

    Nhắm `rare_network_login` (shadow): không ép hành động nhưng vẫn là bằng chứng có trọng số.
    """
    victim = "victim_proxy"
    baseline = tuple(
        AttemptSpec(username=victim, success=True, ip=HANOI_FPT_IP, offset_s=-86400 * (30 - i) + i * 3600, user_agent=CHROME_UA, is_attack_step=False)
        for i in range(10)
    )
    attack = (AttemptSpec(username=victim, success=True, ip=HUE_VIETTEL_IP, offset_s=0, user_agent=CHROME_UA),)
    return ScenarioSpec(
        id="same_country_proxy", title="Proxy cùng quốc gia, khác nhà mạng",
        description="Nạn nhân quen IP Hà Nội (FPT); đăng nhập THÀNH CÔNG một lần từ IP Việt Nam khác (Viettel) — cùng nước, khác ASN.",
        rule_hint="rare_network_login", victim_usernames=(victim,), attempts=baseline + attack,
    )


def build_ua_rotation(rng) -> ScenarioSpec:
    """Nhắm `ua_rotation`: 1 IP, 9 lần sai vào 1 tài khoản qua 6 User-Agent trong 6 phút."""
    victim = "victim_uarot"
    baseline = _baseline((victim,), HANOI_FPT_IP)
    attack = tuple(
        AttemptSpec(username=victim, success=False, ip=ALIBABA_CN_IP, offset_s=i * 40, user_agent=DEVICE_POOL[i % len(DEVICE_POOL)])
        for i in range(9)
    )
    return ScenarioSpec(
        id="ua_rotation", title="Xoay User-Agent",
        description="1 IP, 9 lần sai vào 1 tài khoản, xoay qua 6 User-Agent khác nhau trong 6 phút.",
        rule_hint="ua_rotation", victim_usernames=(victim,), attempts=baseline + attack,
    )


def build_dormant_account_reactivation(rng) -> ScenarioSpec:
    """Nhắm `dormant_account_login`: thành công 120 ngày trước ở VN, rồi đăng nhập lại từ Trung Quốc."""
    victim = "victim_dormant"
    baseline = (AttemptSpec(username=victim, success=True, ip=HANOI_FPT_IP, offset_s=-120 * 86400, user_agent=CHROME_UA, is_attack_step=False),)
    attack = (AttemptSpec(username=victim, success=True, ip=ZENLAYER_CN_IP, offset_s=0, user_agent=FIREFOX_UA),)
    return ScenarioSpec(
        id="dormant_account_reactivation", title="Tài khoản ngủ đông đăng nhập lại",
        description="1 lần thành công 120 ngày trước (VN), im lặng, rồi đăng nhập lại thành công từ Trung Quốc.",
        rule_hint="dormant_account_login", victim_usernames=(victim,), attempts=baseline + attack,
    )


def build_targeted_mimic(rng) -> ScenarioSpec:
    """Kịch bản khó: kẻ tấn công có mật khẩu, đăng nhập đúng giờ hành chính, cùng thành phố, khác ASN, Chrome desktop.

    Không luật enforce nào có lý do khớp; `expect_detectable=False` nên bỏ sót là kết quả dự kiến.
    """
    victim = "victim_mimic"
    baseline = tuple(
        AttemptSpec(username=victim, success=True, ip=HANOI_FPT_IP, offset_s=-86400 * (20 - i) + 10 * 3600, user_agent=CHROME_UA, is_attack_step=False)
        for i in range(15)
    )
    attack = (AttemptSpec(username=victim, success=True, ip=HCMC_VNPT_IP, offset_s=10 * 3600, user_agent=EDGE_UA),)
    return ScenarioSpec(
        id="targeted_mimic", title="Mô phỏng tinh vi (Targeted mimic)",
        description="Đăng nhập thành công đúng giờ hành chính quen thuộc, IP Việt Nam khác (không phải bot/kịch bản) — cố ý không có tín hiệu luật rõ ràng.",
        rule_hint="hybrid_ml", victim_usernames=(victim,), attempts=baseline + attack, expect_detectable=False,
    )


def build_account_enumeration(rng) -> ScenarioSpec:
    """Nhắm `username_enumeration`: 1 IP thử 10 tên không tồn tại, cách nhau ~50 giây."""
    attempts = tuple(
        AttemptSpec(username=f"khong_ton_tai_{i:02d}", success=False, ip=LEVEL3_US_IP, offset_s=i * 50, user_agent=CURL_UA)
        for i in range(10)
    )
    return ScenarioSpec(
        id="account_enumeration", title="Dò danh sách tài khoản",
        description="1 IP thử 10 tên đăng nhập KHÔNG TỒN TẠI, cách nhau ~50 giây.",
        rule_hint="username_enumeration", victim_usernames=(), attempts=attempts,
    )


def build_large_scale_credential_stuffing(rng) -> ScenarioSpec:
    """Nhắm `credential_stuffing`: 1 IP thử 12 tài khoản có thật, tổng 16 lần sai trong 4 phút."""
    usernames = _stuffing_usernames(12)
    baseline = _baseline(usernames, HANOI_FPT_IP, count=6)
    attack = []
    t = 0.0
    for i, u in enumerate(usernames):
        fails = 2 if i % 3 == 0 else 1
        for _ in range(fails):
            attack.append(AttemptSpec(username=u, success=False, ip=QUAD9_IP, offset_s=t, user_agent=CURL_UA))
            t += 15
    return ScenarioSpec(
        id="large_scale_credential_stuffing", title="Nhồi thông tin đăng nhập quy mô lớn",
        description="1 IP thử 12 tài khoản có thật, 16 lần sai tổng cộng, trong 4 phút.",
        rule_hint="credential_stuffing", victim_usernames=usernames, attempts=baseline + tuple(attack),
    )


def build_impossible_travel(rng) -> ScenarioSpec:
    """Nhắm `impossible_travel` và `multi_context_simultaneous`: 2 lần thành công cách 4 phút, Hà Nội rồi Mỹ."""
    victim = "victim_travel"
    baseline = _baseline((victim,), HANOI_FPT_IP)
    attack = (
        AttemptSpec(username=victim, success=True, ip=HANOI_FPT_IP, offset_s=0, user_agent=CHROME_UA),
        AttemptSpec(username=victim, success=True, ip=GOOGLE_US_IP, offset_s=4 * 60, user_agent=CHROME_UA),
    )
    return ScenarioSpec(
        id="impossible_travel", title="Di chuyển bất khả thi",
        description="2 lần đăng nhập thành công cách nhau 4 phút, Hà Nội rồi Mỹ (~13.000km).",
        rule_hint="impossible_travel", victim_usernames=(victim,), attempts=baseline + attack,
    )


BUILDERS = (
    build_slow_password_spray, build_distributed_botnet, build_same_country_proxy, build_ua_rotation,
    build_dormant_account_reactivation, build_targeted_mimic, build_account_enumeration,
    build_large_scale_credential_stuffing, build_impossible_travel,
)


def all_scenarios(rng) -> list[ScenarioSpec]:
    return [build(rng) for build in BUILDERS]
