import logging
import secrets
from functools import lru_cache

from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("config")

# Khoá mẫu đã công khai trong repo, không dùng để ký JWT thật.
_PUBLIC_JWT_SECRETS = frozenset({"change-me-to-a-random-secret", "doi-chuoi-nay-thanh-random-secret-that-dai"})
MIN_JWT_SECRET_BYTES = 32


class Settings(BaseSettings):
    # Lỗi cấu hình không in kèm giá trị vì có thể chứa mật khẩu.
    model_config = SettingsConfigDict(env_file="../.env", extra="ignore", hide_input_in_errors=True)

    app_env: str = "development"
    database_url: str = "postgresql+psycopg2://lad_user:lad_password@localhost:5432/lad_db"
    frontend_origin: str = "http://localhost:5173"

    redis_url: str = "redis://localhost:6379/0"
    geoip_db_path: str = "./geoip/GeoLite2-City.mmdb"
    geoip_asn_db_path: str = "./geoip/GeoLite2-ASN.mmdb"

    jwt_secret_key: str = "change-me-to-a-random-secret"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60

    # Chỉ bật khi chạy sau proxy tin cậy, nếu không client tự khai được IP.
    trust_forwarded_for: bool = False
    trusted_proxies: str = "127.0.0.1,::1"

    scoring_failure_action: str = "step_up"

    # OTP mock chỉ dùng để kiểm thử, production phải dùng smtp.
    otp_delivery_mode: str = "mock"
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_use_tls: bool = True
    smtp_username: str = ""
    smtp_password: SecretStr = SecretStr("")
    smtp_from_email: str = ""
    smtp_from_name: str = "Hệ thống phát hiện đăng nhập bất thường"
    smtp_timeout_seconds: float = 10.0
    # Ngoài production, mọi tài khoản nhận OTP về địa chỉ này.
    otp_demo_recipient: str = ""

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"

    @model_validator(mode="after")
    def _otp_delivery_is_safe(self) -> "Settings":
        self.otp_delivery_mode = self.otp_delivery_mode.strip().lower()
        if self.otp_delivery_mode not in ("mock", "smtp"):
            raise ValueError("OTP_DELIVERY_MODE chỉ nhận 'mock' hoặc 'smtp'")
        self.smtp_host = self.smtp_host.strip()
        self.smtp_username = self.smtp_username.strip()
        # App Password của Google hiển thị có dấu cách nên cần bỏ đi.
        self.smtp_password = SecretStr("".join(self.smtp_password.get_secret_value().split()))
        self.smtp_from_email = self.smtp_from_email.strip()
        self.otp_demo_recipient = self.otp_demo_recipient.strip()
        if self.is_production:
            if self.otp_delivery_mode == "mock":
                raise ValueError("OTP_DELIVERY_MODE=mock không được phép khi APP_ENV=production, đặt OTP_DELIVERY_MODE=smtp")
            if self.otp_demo_recipient:
                raise ValueError("OTP_DEMO_RECIPIENT không được phép khi APP_ENV=production, OTP phải gửi tới email của tài khoản")
        if self.otp_delivery_mode == "smtp":
            missing = [name for name, value in (
                ("SMTP_HOST", self.smtp_host), ("SMTP_USERNAME", self.smtp_username),
                ("SMTP_PASSWORD", self.smtp_password.get_secret_value()), ("SMTP_FROM_EMAIL", self.smtp_from_email),
            ) if not value]
            if missing:
                raise ValueError(f"OTP_DELIVERY_MODE=smtp nhưng thiếu cấu hình: {', '.join(missing)} (điền trong .env)")
            if self.smtp_timeout_seconds <= 0:
                raise ValueError("SMTP_TIMEOUT_SECONDS phải lớn hơn 0")
        return self

    @property
    def frontend_origins(self) -> list[str]:
        return [origin.strip().rstrip("/") for origin in self.frontend_origin.split(",") if origin.strip()]

    @property
    def trusted_proxy_hosts(self) -> frozenset[str]:
        return frozenset(host.strip() for host in self.trusted_proxies.split(",") if host.strip())

    @model_validator(mode="after")
    def _scoring_failure_action_is_known(self) -> "Settings":
        self.scoring_failure_action = self.scoring_failure_action.strip().lower()
        if self.scoring_failure_action not in ("step_up", "allow"):
            raise ValueError("SCORING_FAILURE_ACTION chỉ nhận 'step_up' hoặc 'allow'")
        return self

    @model_validator(mode="after")
    def _jwt_secret_must_be_private(self) -> "Settings":
        """Production từ chối khoá JWT mẫu hoặc quá ngắn."""
        if self.jwt_secret_key not in _PUBLIC_JWT_SECRETS and len(self.jwt_secret_key.encode("utf-8")) >= MIN_JWT_SECRET_BYTES:
            return self
        if self.is_production:
            raise ValueError(f"JWT_SECRET_KEY là giá trị mẫu công khai hoặc ngắn hơn {MIN_JWT_SECRET_BYTES} byte, đặt khoá ngẫu nhiên trong .env")
        logger.warning(
            "JWT_SECRET_KEY là giá trị mẫu công khai hoặc ngắn hơn %d byte, dùng khoá ngẫu nhiên tạm cho tiến trình này (đăng nhập "
            "quản trị lại sau mỗi lần khởi động). Đặt khoá riêng: python -c \"import secrets; print(secrets.token_urlsafe(48))\"",
            MIN_JWT_SECRET_BYTES,
        )
        self.jwt_secret_key = secrets.token_urlsafe(48)
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
