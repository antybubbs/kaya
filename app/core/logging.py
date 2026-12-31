"""Keep credential-bearing values out of every log that this process writes."""

import logging
import re

# Addresses whose query carries a remote session, sign-in, invitation or reset token.
_SENSITIVE_QUERY = re.compile(
    r"(/remote-manager/\d+/(?:rdp|vnc)/ws"
    r"|/auth/oidc/(?:callback|link/invitation)"
    r"|/reset-password)(/?)\?[^\s\"']*"
)
# Links whose path carries the token: shared Wallboards, and Secure Send at the site root.
_SENSITIVE_PATH = re.compile(
    r"(/monitoring/ip-wan-monitor/wallboard/shared/)[^/?\s\"']+"
    r"|(?<![^\s\"'])/[\w-]{64}(?![\w-])"
)
# Remote session tokens, and everything else that Kaya encrypts, start like this.
_ENCRYPTED_VALUE = re.compile(r"gAAAA[\w-]{16,}(?:=|%3[Dd])*")


def redact(text: str) -> str:
    text = _SENSITIVE_QUERY.sub(r"\1\2?[redacted]", text)
    text = _SENSITIVE_PATH.sub(lambda match: (match[1] or "/") + "[redacted]", text)
    return _ENCRYPTED_VALUE.sub("[redacted]", text)


def _clean(value):
    if value is None or isinstance(value, (int, float)):
        return value
    try:
        text = str(value)
    except Exception:  # logging reports values that cannot be shown
        return value
    cleaned = redact(text)
    return value if cleaned == text else cleaned


def redact_record(record: logging.LogRecord) -> logging.LogRecord:
    if isinstance(record.args, dict):
        record.args = {key: _clean(value) for key, value in record.args.items()}
    elif record.args:
        record.args = tuple(_clean(value) for value in record.args)
    if record.args and isinstance(record.msg, str):
        # Only complete tokens: a wider match could remove a %s placeholder.
        record.msg = _ENCRYPTED_VALUE.sub("[redacted]", record.msg)
    else:
        record.msg = _clean(record.msg)
    if record.exc_info and record.exc_info[0]:
        text = logging.Formatter().formatException(record.exc_info)
        cleaned = redact(text)
        if cleaned != text:
            record.exc_text = cleaned  # formatters use this instead of the original
    return record


def install_log_redaction() -> None:
    """Redact records as they are created, whichever logger or library writes them.

    Uvicorn logs WebSocket addresses to ``uvicorn.error``, not ``uvicorn.access``, so
    filters on named loggers are easy to miss.
    """
    create = logging.getLogRecordFactory()
    if getattr(create, "redacts_credentials", False):
        return

    def create_redacted(*args, **kwargs):
        return redact_record(create(*args, **kwargs))

    create_redacted.redacts_credentials = True
    logging.setLogRecordFactory(create_redacted)
