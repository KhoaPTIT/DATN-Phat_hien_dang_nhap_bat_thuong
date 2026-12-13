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

HANOI_FPT_IP = "210.245.88.1"  # FPT Telecom, ASN 18403, Hà Nội, IP nhà của nạn nhân mẫu
HCMC_VNPT_IP = "14.169.1.1"  # VNPT, ASN 45899, TP.HCM
HUE_VIETTEL_IP = "203.113.128.1"  # Viettel, ASN 7552, Việt Nam
HUE_VNPT_IP = "203.162.4.190"  # VNPT, ASN 45899, Việt Nam, khác thành phố với HCMC_VNPT_IP
GOOGLE_US_IP = "8.8.8.8"  # Google, ASN 15169, Mỹ
LEVEL3_US_IP = "4.2.2.2"  # Level 3, ASN 3356, Mỹ
ALIBABA_CN_IP = "223.5.5.5"  # Alibaba, ASN 45102, Trung Quốc
ZENLAYER_CN_IP = "114.114.114.114"  # Zenlayer, ASN 21859, Trung Quốc
CLOUDFLARE_IP = "1.1.1.1"  # Cloudflare, ASN 13335, không có thông tin địa lý
QUAD9_IP = "9.9.9.9"  # Quad9, ASN 19281, không có thông tin địa lý
BOTNET_IPS = (GOOGLE_US_IP, LEVEL3_US_IP, ALIBABA_CN_IP, ZENLAYER_CN_IP, CLOUDFLARE_IP, QUAD9_IP, HCMC_VNPT_IP, HUE_VIETTEL_IP)


@dataclass(frozen=True)
class AttemptSpec:
    username: str
    success: bool
    ip: str
    offset_s: float
    user_agent: str = CHROME_UA
    is_attack_step: bool = True


@dataclass(frozen=True)
class ScenarioSpec:
    id: str
    title: str
    description: str
    rule_hint: str
    victim_usernames: tuple[str, ...]
    attempts: tuple[AttemptSpec, ...]
    expect_detectable: bool = True  # False khi kịch bản cố ý khó, bỏ sót không phải lỗi runner

    @property
    def attack_attempts(self) -> tuple[AttemptSpec, ...]:
        return tuple(a for a in self.attempts if a.is_attack_step)


def _spray_usernames(n: int) -> tuple[str, ...]:
    return tuple(f"victim_spray_{i:02d}" for i in range(n))


def _stuffing_usernames(n: int) -> tuple[str, ...]:
    return tuple(f"victim_stuffing_{i:02d}" for i in range(n))


def _baseline(usernames: Sequence[str], ip: str, *, count: int = 10, hour_offset_s: float = 10 * 3600) -> tuple[AttemptSpec, ...]:
    """Bắt buộc cho mọi kịch bản vì tài khoản chưa có lịch sử sẽ bị báo chỉ vì là lần đầu."""
    return tuple(
        AttemptSpec(username=u, success=True, ip=ip, offset_s=-(count - i) * 86400 + hour_offset_s, user_agent=CHROME_UA, is_attack_step=False)
        for u in usernames
        for i in range(count)
    )


def build_slow_password_spray(rng) -> ScenarioSpec:
    usernames = _spray_usernames(18)
    baseline = _baseline(usernames, HANOI_FPT_IP, count=6)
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
    victim = "victim_botnet"
    baseline = _baseline((victim,), HANOI_FPT_IP)
    attack = tuple(
        AttemptSpec(username=victim, success=False, ip=ip, offset_s=i * 5 * 60, user_agent=rng.choice(DEVICE_POOL))
        for i, ip in enumerate(BOTNET_IPS)
    )
    return ScenarioSpec(
        id="distributed_botnet", title="Botnet phân tán vào một tài khoản",
        description="8 IP thật khác nhau (nhiều ASN, mô phỏng botnet), mỗi IP 1 lần sai vào CÙNG một tài khoản, dồn trong ~40 phút.",
        rule_hint="distributed_bruteforce", victim_usernames=(victim,), attempts=baseline + attack,
    )


def build_same_country_proxy(rng) -> ScenarioSpec:
    victim = "victim_proxy"
    baseline = tuple(
        AttemptSpec(username=victim, success=True, ip=HANOI_FPT_IP, offset_s=-86400 * (30 - i) + i * 3600, user_agent=CHROME_UA, is_attack_step=False)
        for i in range(10)
    )
    attack = (AttemptSpec(username=victim, success=True, ip=HUE_VIETTEL_IP, offset_s=0, user_agent=CHROME_UA),)
    return ScenarioSpec(
        id="same_country_proxy", title="Proxy cùng quốc gia, khác nhà mạng",
        description="Nạn nhân quen IP Hà Nội (FPT); đăng nhập THÀNH CÔNG một lần từ IP Việt Nam khác (Viettel), cùng nước, khác ASN.",
        rule_hint="rare_network_login", victim_usernames=(victim,), attempts=baseline + attack,
    )


def build_ua_rotation(rng) -> ScenarioSpec:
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
    victim = "victim_dormant"
    baseline = (AttemptSpec(username=victim, success=True, ip=HANOI_FPT_IP, offset_s=-120 * 86400, user_agent=CHROME_UA, is_attack_step=False),)
    attack = (AttemptSpec(username=victim, success=True, ip=ZENLAYER_CN_IP, offset_s=0, user_agent=FIREFOX_UA),)
    return ScenarioSpec(
        id="dormant_account_reactivation", title="Tài khoản ngủ đông đăng nhập lại",
        description="1 lần thành công 120 ngày trước (VN), im lặng, rồi đăng nhập lại thành công từ Trung Quốc.",
        rule_hint="dormant_account_login", victim_usernames=(victim,), attempts=baseline + attack,
    )


def build_targeted_mimic(rng) -> ScenarioSpec:
    victim = "victim_mimic"
    baseline = tuple(
        AttemptSpec(username=victim, success=True, ip=HANOI_FPT_IP, offset_s=-86400 * (20 - i) + 10 * 3600, user_agent=CHROME_UA, is_attack_step=False)
        for i in range(15)
    )
    attack = (AttemptSpec(username=victim, success=True, ip=HCMC_VNPT_IP, offset_s=10 * 3600, user_agent=EDGE_UA),)
    return ScenarioSpec(
        id="targeted_mimic", title="Mô phỏng tinh vi (Targeted mimic)",
        description="Đăng nhập thành công đúng giờ hành chính quen thuộc, IP Việt Nam khác (không phải bot/kịch bản), cố ý không có tín hiệu luật rõ ràng.",
        rule_hint="hybrid_ml", victim_usernames=(victim,), attempts=baseline + attack, expect_detectable=False,
    )


def build_account_enumeration(rng) -> ScenarioSpec:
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
