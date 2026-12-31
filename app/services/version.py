import asyncio
import json
import re
import threading
from dataclasses import dataclass
import httpx

from app.core.config import get_settings


@dataclass
class VersionCache:
    latest_version: str | None = None
    release_url: str | None = None


_cache = VersionCache()
_cache_lock = threading.Lock()

SHA_PATTERN = re.compile(r"^[0-9a-f]{7,40}$")
DEV_PATTERN = re.compile(r"^dev\d+\.\d+\.\d+$", re.IGNORECASE)


def normalize_version(version: str) -> tuple[int, ...]:
    clean = version.strip().lower().removeprefix("v").removeprefix("dev")
    parts: list[int] = []

    for part in clean.split("."):
        digits = ""

        for char in part:
            if not char.isdigit():
                break

            digits += char

        if digits:
            parts.append(int(digits))

    return tuple(parts)


def display_version(version: str) -> str:
    version = version.strip()

    if DEV_PATTERN.match(version):
        return version

    if SHA_PATTERN.match(version.lower()):
        return f"dev build ({version[:7]})"

    return version


def _fetch_latest_release() -> tuple[str | None, str | None]:
    settings = get_settings()

    if not re.fullmatch(r"[\w-]+/[\w.-]+", settings.github_repo):
        return None, None
    try:
        with httpx.stream(
            "GET",
            f"https://api.github.com/repos/{settings.github_repo}/releases/latest",
            headers={"User-Agent": "Kaya", "Accept-Encoding": "identity"},
            trust_env=False,
            timeout=3,
            follow_redirects=False,
        ) as response:
            response.raise_for_status()
            body = bytearray()
            for chunk in response.iter_bytes(65536):
                body.extend(chunk)
                if len(body) > 1024 * 1024:
                    return None, None
            tag = json.loads(body)["tag_name"]
            if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
                return None, None
            return tag, f"https://github.com/{settings.github_repo}/releases/tag/{tag}"
    except (httpx.HTTPError, ValueError, TypeError, KeyError, RecursionError):
        return None, None


def cached_release() -> list[str | None]:
    with _cache_lock:
        return [_cache.latest_version, _cache.release_url]


def restore_release(saved: list[str | None]) -> None:
    """Adopt a persisted release only until this process has checked for itself."""
    tag = saved[0]
    if not tag or not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        return
    with _cache_lock:
        if not _cache.latest_version:
            _cache.latest_version = tag
            _cache.release_url = (
                f"https://github.com/{get_settings().github_repo}/releases/tag/{tag}"
            )


def refresh_latest_release() -> bool:
    latest, release_url = _fetch_latest_release()

    if not latest:
        return False

    with _cache_lock:
        _cache.latest_version = latest
        _cache.release_url = release_url
    return True


async def version_check_loop() -> None:
    while True:
        interval = max(300, get_settings().version_check_interval_seconds)
        await asyncio.sleep(interval)
        await asyncio.to_thread(refresh_latest_release)


def latest_release() -> tuple[str | None, str | None]:
    with _cache_lock:
        return _cache.latest_version, _cache.release_url


def version_status() -> dict[str, str | bool | None]:
    settings = get_settings()
    installed = settings.app_version

    is_dev = bool(
        not re.fullmatch(r"v?\d+\.\d+\.\d+", installed.strip())
        or SHA_PATTERN.match(installed.strip().lower())
    )

    latest, release_url = latest_release()

    update_available = False

    if (
        latest
        and not is_dev
        and normalize_version(latest)
        and normalize_version(installed)
    ):
        update_available = normalize_version(latest) > normalize_version(installed)

    release_url = (
        release_url or f"https://github.com/{settings.github_repo}/releases/latest"
    )

    return {
        "installed": installed,
        "installed_display": display_version(installed),
        "is_dev": is_dev,
        "latest": latest,
        "release_url": release_url,
        "update_available": update_available,
    }
