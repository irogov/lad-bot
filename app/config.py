from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


@dataclass(frozen=True)
class TariffPlan:
    code: str
    title: str
    days: int
    price_rub: int
    badge: str = ""


TARIFF_PLANS: Dict[str, TariffPlan] = {
    "pro_30": TariffPlan(
        code="pro_30",
        title="Pro • 1 месяц",
        days=30,
        price_rub=299,
        badge="Базовый",
    ),
    "pro_90": TariffPlan(
        code="pro_90",
        title="Pro • 3 месяца",
        days=90,
        price_rub=790,
        badge="Выгода 12%",
    ),
    "pro_365": TariffPlan(
        code="pro_365",
        title="Pro • 1 год",
        days=365,
        price_rub=2490,
        badge="Выгода 30%",
    ),
}

FREE_LIMITS = {
    "max_chats": 1,
    "max_stopwords": 15,
    "max_active_giveaways": 1,
    "max_giveaway_participants": 50,
    "max_scheduled_posts": 0,
    "allow_comment_moderation": False,
    "allow_scheduled_posts": False,
    "allow_auto_comment": False,
    "allow_whitelabel": False,
    "allow_domain_whitelist": False,
}

PRO_LIMITS = {
    "max_chats": 15,
    "max_stopwords": 500,
    "max_active_giveaways": 25,
    "max_giveaway_participants": 100_000,
    "max_scheduled_posts": 50,
    "allow_comment_moderation": True,
    "allow_scheduled_posts": True,
    "allow_auto_comment": True,
    "allow_whitelabel": True,
    "allow_domain_whitelist": True,
}


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "y", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return int(raw.strip())


def _env_int_list(name: str) -> List[int]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return []
    result: List[int] = []
    for part in raw.split(","):
        part = part.strip()
        if part and part.lstrip("-").isdigit():
            result.append(int(part))
    return result


@dataclass
class Settings:
    # MAX Bot API
    max_bot_token: str = ""
    max_api_base_url: str = "https://platform-api2.max.ru"
    max_webhook_secret: str = ""
    webhook_base_url: str = ""
    bot_mode: str = "webhook"  # "webhook" | "polling"
    ca_bundle_path: Optional[str] = None
    max_ssl_verify: bool = True
    auto_fetch_ru_ca: bool = True

    # Server & storage (Bothost.ru compatible)
    host: str = "0.0.0.0"
    port: int = 8080
    data_dir: Path = field(default_factory=lambda: Path("/app/data"))
    db_filename: str = "maxguard.db"
    trust_proxy_headers: bool = True
    trusted_proxy_hops: int = 1
    max_webhook_body_bytes: int = 262_144  # 256 KB

    # YooKassa
    yookassa_shop_id: str = ""
    yookassa_secret_key: str = ""
    yookassa_return_url: str = "https://max.ru"
    yookassa_verify_ip: bool = True
    yookassa_send_receipt: bool = False
    yookassa_vat_code: int = 1
    yookassa_tax_system_code: Optional[int] = None

    # Product & owner settings
    owner_user_ids: List[int] = field(default_factory=list)
    bot_brand_name: str = "Лад"
    support_contact: str = ""
    trial_days: int = 3
    timezone_offset_hours: int = 3
    log_level: str = "INFO"

    @property
    def db_path(self) -> Path:
        return self.data_dir / self.db_filename

    @property
    def max_webhook_url(self) -> str:
        base = self.webhook_base_url.rstrip("/")
        return f"{base}/webhook/max" if base else ""

    @property
    def yookassa_enabled(self) -> bool:
        return bool(self.yookassa_shop_id and self.yookassa_secret_key)

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir_raw = os.getenv("DATA_DIR", "/app/data").strip()
        tax_sys_raw = os.getenv("YOOKASSA_TAX_SYSTEM_CODE", "").strip()
        ca_bundle = os.getenv("CA_BUNDLE_PATH") or os.getenv("SSL_CERT_FILE") or None
        if ca_bundle and not os.path.exists(ca_bundle):
            ca_bundle = None

        return cls(
            max_bot_token=(os.getenv("MAX_BOT_TOKEN") or os.getenv("BOT_TOKEN") or os.getenv("TOKEN") or "").strip(),
            max_api_base_url=os.getenv("MAX_API_BASE_URL", "https://platform-api2.max.ru").rstrip("/"),
            max_webhook_secret=os.getenv("MAX_WEBHOOK_SECRET", "").strip(),
            webhook_base_url=os.getenv("WEBHOOK_BASE_URL", "").strip().rstrip("/"),
            bot_mode=os.getenv("BOT_MODE", "webhook").strip().lower(),
            ca_bundle_path=ca_bundle,
            max_ssl_verify=_env_bool("MAX_SSL_VERIFY", True),
            auto_fetch_ru_ca=_env_bool("AUTO_FETCH_RU_CA", True),
            host=os.getenv("HOST", "0.0.0.0").strip(),
            port=_env_int("PORT", 8080),
            data_dir=Path(data_dir_raw),
            db_filename=os.getenv("DB_FILENAME", "maxguard.db").strip(),
            trust_proxy_headers=_env_bool("TRUST_PROXY_HEADERS", True),
            trusted_proxy_hops=max(1, _env_int("TRUSTED_PROXY_HOPS", 1)),
            max_webhook_body_bytes=max(16_384, _env_int("MAX_WEBHOOK_BODY_BYTES", 262_144)),
            yookassa_shop_id=os.getenv("YOOKASSA_SHOP_ID", "").strip(),
            yookassa_secret_key=os.getenv("YOOKASSA_SECRET_KEY", "").strip(),
            yookassa_return_url=os.getenv("YOOKASSA_RETURN_URL", "https://max.ru").strip(),
            yookassa_verify_ip=_env_bool("YOOKASSA_VERIFY_IP", True),
            yookassa_send_receipt=_env_bool("YOOKASSA_SEND_RECEIPT", False),
            yookassa_vat_code=_env_int("YOOKASSA_VAT_CODE", 1),
            yookassa_tax_system_code=int(tax_sys_raw) if tax_sys_raw.isdigit() else None,
            owner_user_ids=_env_int_list("OWNER_USER_IDS"),
            bot_brand_name=os.getenv("BOT_BRAND_NAME", "Лад").strip() or "Лад",
            support_contact=os.getenv("SUPPORT_CONTACT", "").strip(),
            trial_days=_env_int("TRIAL_DAYS", 3),
            timezone_offset_hours=_env_int("TZ_OFFSET_HOURS", 3),
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper(),
        )

    def validate_for_runtime(self) -> List[str]:
        errors: List[str] = []
        if not self.max_bot_token:
            errors.append("MAX_BOT_TOKEN не задан.")
        if self.bot_mode not in {"webhook", "polling"}:
            errors.append(f"BOT_MODE должен быть 'webhook' или 'polling', получено: {self.bot_mode!r}")
        if self.bot_mode == "webhook":
            if not self.max_webhook_secret:
                errors.append("MAX_WEBHOOK_SECRET обязателен в режиме webhook (без него /webhook/max вернёт 503).")
            elif not (5 <= len(self.max_webhook_secret) <= 256):
                errors.append("MAX_WEBHOOK_SECRET должен быть длиной от 5 до 256 символов.")
            if self.webhook_base_url and not self.webhook_base_url.startswith("https://"):
                errors.append("WEBHOOK_BASE_URL обязан начинаться с https:// (требование MAX Bot API).")
        return errors
