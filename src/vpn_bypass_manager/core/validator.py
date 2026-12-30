"""Domain normalization, validation, and overlap detection."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from vpn_bypass_manager.core.models import DomainRule

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass
class ValidationResult:
    valid: bool
    normalized: str = ""
    error: str = ""
    stripped_wildcard: bool = False


def normalize_and_validate_domain(raw_input: str) -> ValidationResult:
    """Normalize a user-entered domain/URL and validate RFC hostname rules."""
    text = (raw_input or "").strip()
    if not text:
        return ValidationResult(False, error="نام دامنه را وارد کنید.")

    # Reject spaces inside input
    if any(ch.isspace() for ch in text):
        return ValidationResult(False, error="نام دامنه نباید شامل فاصله باشد.")

    # Extract hostname if user pasted a URL
    if "://" in text:
        parsed = urlparse(text)
        text = parsed.hostname or ""
    else:
        # Strip path/query/port if pasted like example.com/path or example.com:443
        text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in text and not text.startswith("["):
            host_part, _, port_part = text.rpartition(":")
            if port_part.isdigit():
                text = host_part

    text = text.strip().rstrip(".").lower()
    stripped_wildcard = False
    if text.startswith("*."):
        text = text[2:]
        stripped_wildcard = True

    if not text:
        return ValidationResult(False, error="نام دامنه معتبر نیست.")

    # Reject IP addresses (IPv4 / IPv6) since this manager handles domain-based rules
    try:
        ipaddress.ip_address(text.strip("[]"))
        return ValidationResult(
            False,
            error="آدرس IP پشتیبانی نمی‌شود؛ لطفاً نام دامنه (مثلاً example.com) وارد کنید.",
        )
    except ValueError:
        pass

    # Convert Unicode/IDN domains cleanly
    try:
        ascii_domain = text.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return ValidationResult(False, error="ساختار دامنه معتبر نیست.")

    if len(ascii_domain) > 253:
        return ValidationResult(False, error="طول نام دامنه بیش از ۲۵۳ کاراکتر است.")

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return ValidationResult(
            False,
            error="دامنه باید حداقل یک پسوند معتبر داشته باشد (مثلاً example.com).",
        )

    for label in labels:
        if not label or not _LABEL_RE.match(label):
            return ValidationResult(
                False,
                error="دامنه فقط می‌تواند شامل حروف انگلیسی، ارقام، نقطه و خط تیره باشد.",
            )

    if labels[-1].isdigit():
        return ValidationResult(False, error="پسوند دامنه نمی‌تواند فقط عدد باشد.")

    return ValidationResult(
        valid=True,
        normalized=ascii_domain,
        stripped_wildcard=stripped_wildcard,
    )


def find_rule_conflict(
    candidate_domain: str,
    candidate_include_subdomains: bool,
    existing_rules: list[DomainRule],
    ignore_rule_id: str = "",
) -> tuple[str | None, str]:
    """
    Detect duplicate or overlapping subdomain rules.
    Returns (conflict_type, message):
      - "duplicate": exact same domain already exists
      - "covered": an active parent rule with include_subdomains already covers this domain
      - "covers": this rule with include_subdomains would cover an existing child rule
      - None: no conflict
    """
    # Always check exact duplicates across ALL rules before checking parent/child coverage,
    # otherwise an earlier parent rule (e.g. meta.com) hides an exact duplicate (e.g. auth.meta.com).
    for rule in existing_rules:
        if ignore_rule_id and rule.id == ignore_rule_id:
            continue
        if rule.domain == candidate_domain:
            return ("duplicate", f"دامنه {candidate_domain} قبلاً در فهرست ثبت شده است.")

    for rule in existing_rules:
        if ignore_rule_id and rule.id == ignore_rule_id:
            continue
        if rule.enabled and rule.include_subdomains and candidate_domain.endswith("." + rule.domain):
            return (
                "covered",
                f"دامنه {candidate_domain} هم‌اکنون زیرمجموعه قانون فعال {rule.domain} است.",
            )

        if candidate_include_subdomains and rule.domain.endswith("." + candidate_domain):
            state = "" if rule.enabled else " (غیرفعال)"
            return (
                "covers",
                f"فعال‌سازی زیردامنه‌ها برای {candidate_domain} دامنه {rule.domain}{state} را هم پوشش می‌دهد.",
            )

    return (None, "")


def domain_entry_hint(normalized_domain: str) -> str:
    """Return a non-blocking hint when a user enters a www.<domain> host.

    Never mutates the input; simply reminds users that bare <domain> and sibling
    subdomains won't be covered unless they enter <domain> instead.
    """
    dom = (normalized_domain or "").strip().lower()
    if dom.startswith("www.") and len(dom.split(".")) >= 3:
        bare = dom[4:]
        if bare:
            return (
                f"نکته: فقط \u2066{dom}\u2069 پوشش داده می‌شود؛ "
                f"برای شامل شدن \u2066{bare}\u2069 و سایر زیردامنه‌ها، \u2066{bare}\u2069 را وارد کنید."
            )
    return ""


def parse_domain_batch(text: str) -> list[str]:
    """Split multi-line, tab, comma-separated, or semicolon-separated domain inputs, stripping comments."""
    results: list[str] = []
    for line in (text or "").splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        for tok in re.split(r"[,;\t]+", stripped):
            item = tok.strip()
            if item:
                results.append(item)
    return results
