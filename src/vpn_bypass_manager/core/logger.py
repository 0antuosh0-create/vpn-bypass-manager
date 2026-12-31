"""Safe rotating logger that redacts sensitive tokens, credentials, and URLs."""

from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

_SENSITIVE_PATTERNS = [
    (re.compile(r'(?i)(authorization\s*[:=]\s*(?:bearer|basic|digest)\s+)[A-Za-z0-9._~+/=-]+'), r'\1<REDACTED>'),
    (re.compile(r'(?i)(bearer\s+|basic\s+|digest\s+)[A-Za-z0-9._~+/=-]+'), r'\1<REDACTED>'),
    (re.compile(r'(?i)(token|password|password_hash|secret|authorization|x-local-token|uuid|publicKey|privateKey|shortId|preSharedKey)\s*[:=]\s*["\']?[^\s,;"\'}]+["\']?'), r'\1=<REDACTED>'),
    (re.compile(r'(?i)("(?:token|password|password_hash|secret|authorization|x-local-token|uuid|publicKey|privateKey|shortId|preSharedKey)"\s*:\s*)"[^"]*"'), r'\1"<REDACTED>"'),
    (re.compile(r'(?i)((?:https?|socks(?:4a?|5h?)?|ftp)://)[^\s/@:]+:[^\s/@]+@'), r'\1<REDACTED>@'),
    (re.compile(r'(?i)(vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|wg|wireguard|anytls)://[^\s"\']+'), r'\1://<REDACTED>'),
    (re.compile(r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', re.IGNORECASE), '<UUID>'),
]


def redact_text(text: str) -> str:
    """Remove tokens, passwords, UUIDs, and proxy subscription URIs from log lines."""
    result = text
    for pattern, repl in _SENSITIVE_PATTERNS:
        result = pattern.sub(repl, result)
    return result


class _RedactingFormatter(logging.Formatter):
    """Formatter that also redacts formatted tracebacks (exc_info/stack_info)."""

    def format(self, record: logging.LogRecord) -> str:
        return redact_text(super().format(record))


class RedactingFilter(logging.Filter):
    """Logging filter that redacts sensitive fields before writing to disk."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if isinstance(record.exc_text, str):
            record.exc_text = redact_text(record.exc_text)
        if record.args:
            def _redact_arg(arg: object) -> object:
                if isinstance(arg, str):
                    return redact_text(arg)
                if isinstance(arg, Exception):
                    return redact_text(str(arg))
                return arg

            if isinstance(record.args, tuple):
                record.args = tuple(_redact_arg(a) for a in record.args)
            elif isinstance(record.args, dict):
                record.args = {k: _redact_arg(v) for k, v in record.args.items()}
        return True


def setup_logger(log_dir: Path) -> logging.Logger:
    """Configure and return the application logger, rebinding if log_dir changed."""
    log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("vpn_bypass_manager")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    target_log = (log_dir / "app.log").resolve()
    existing_match = False
    for handler in list(logger.handlers):
        if isinstance(handler, RotatingFileHandler) and Path(handler.baseFilename).resolve() == target_log:
            existing_match = True
        else:
            handler.close()
            logger.removeHandler(handler)

    if not existing_match:
        handler = RotatingFileHandler(
            target_log, maxBytes=1_048_576, backupCount=3, encoding="utf-8"
        )
        formatter = _RedactingFormatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)

    return logger
