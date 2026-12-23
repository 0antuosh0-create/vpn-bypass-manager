"""Persian UI formatting helpers and consistent microcopy constants."""

from __future__ import annotations

from datetime import datetime
from vpn_bypass_manager.core.models import VerificationStage

_PERSIAN_DIGITS = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")


def fa_num(value: int | str) -> str:
    """Convert ASCII digits to Persian numerals for counters and dates."""
    return str(value).translate(_PERSIAN_DIGITS)


def format_iso_short_fa(iso_str: str) -> str:
    """Format an ISO timestamp cleanly with Persian digits."""
    if not iso_str:
        return "—"
    try:
        dt = datetime.fromisoformat(iso_str)
        return fa_num(dt.strftime("%Y-%m-%d  %H:%M:%S"))
    except ValueError:
        return fa_num(iso_str[:19].replace("T", " "))


def stage_label_fa(stage: VerificationStage) -> tuple[str, str]:
    """Return (Persian label, semantic badge key) for a verification stage."""
    mapping = {
        VerificationStage.NOT_CHECKED: ("بررسی‌نشده", "neutral"),
        VerificationStage.SAVED_ONLY: ("ذخیره در فایل", "warn"),
        VerificationStage.LOADED_BY_CLIENT: ("بارگذاری‌شده در VPN", "info"),
        VerificationStage.DIRECT_VERIFIED: ("مسیر مستقیم تأیید شد", "ok"),
        VerificationStage.INCONCLUSIVE: ("نامشخص / بدون پاسخ", "warn"),
        VerificationStage.UNSUPPORTED: ("پشتیبانی‌نشده", "neutral"),
        VerificationStage.FAILED: ("ناموفق", "err"),
    }
    return mapping.get(stage, ("نامشخص", "neutral"))
