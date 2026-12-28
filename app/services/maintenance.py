"""Daily checks shared by all workers. Never send database, image or host data."""

import asyncio
import json
import logging
import os
import re
import tempfile
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

try:
    import fcntl
except ImportError:  # Windows development only; deployments run on Linux.
    fcntl = None

import httpx

from app.core.config import get_settings
from app.db.platform_compatibility import (
    SUPPORTED_POSTGRES_IMAGE,
    SUPPORTED_POSTGRES_MAJOR,
)
from app.services.software_inventory import (
    GITHUB,
    audit_findings,
    NUMBER,
    PACKAGE,
    build,
    canonical,
    component,
    images,
    inventory,
    load_report,
)
from app.services import version as release
from app.services.version import refresh_latest_release

logger = logging.getLogger(__name__)
DAY = timedelta(days=1)
MANUAL = timedelta(minutes=15)
# An interrupted run or a new build may retry sooner, but never on every restart.
RETRY = timedelta(hours=1)
cache = {}
ci_findings = {}
upstream = {}
image_rows = []
last_attempt = last_success = None
checking = False
partial = False
finished = False
checked_build = ""
wake = None
_loaded = None


def now():
    return datetime.now(UTC)


def state_file() -> Path:
    return Path(get_settings().data_dir) / "software-checks.json"


@contextmanager
def state_lock():
    """Serialise short state updates between workers. Never held during requests."""
    with state_file().with_suffix(".lock").open("a") as handle:
        if fcntl:
            fcntl.flock(handle, fcntl.LOCK_EX)
        yield  # Closing the handle releases the lock.


def _encode(value):
    if isinstance(value, datetime):
        return {"$time": value.isoformat()}
    if isinstance(value, set):
        return {"$set": sorted(value)}
    raise TypeError(type(value).__name__)


def _decode(value):
    if "$time" in value:
        return datetime.fromisoformat(value["$time"])
    return set(value["$set"]) if "$set" in value else value


def sync():
    """Adopt results saved by another worker or before a restart."""
    global cache, upstream, last_attempt, last_success, partial, finished
    global checked_build, _loaded
    path = state_file()
    try:
        stamp = path.stat().st_mtime_ns
        if checking or stamp == _loaded:
            return
        state = json.loads(json.dumps(load_report(path)), object_hook=_decode)
        loaded = {tuple(key): row for key, row in state["cache"]}
        attempt, success = state["attempt"], state["success"]
        if attempt > now() or (success and success > now()):
            raise ValueError("Future check")
        upstream, cache = dict(state["upstream"]), loaded
        last_attempt, last_success = attempt, success
        partial, finished = bool(state["partial"]), bool(state["finished"])
        checked_build = state["build"]
        release.restore_release(state["release"])
        _loaded = stamp
    except FileNotFoundError:
        return
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        logger.warning("Ignoring unreadable software check state")


def save():
    global _loaded
    path = state_file()
    state = dict(
        attempt=last_attempt,
        success=last_success,
        partial=partial,
        finished=finished,
        build=checked_build,
        release=release.cached_release(),
        upstream=upstream,
        cache=list(cache.items()),
    )
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".software-checks-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(state, stream, default=_encode)
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    _loaded = path.stat().st_mtime_ns


def writable() -> bool:
    """Try what save() needs: the lock, a file of similar size and the target."""
    path = state_file()
    try:
        with state_lock():
            size = path.stat().st_size if path.exists() else 0
            with tempfile.NamedTemporaryFile(
                dir=path.parent, prefix=".software-checks-"
            ) as probe:
                probe.write(b"\0" * (size + 65536))
                probe.flush()
        return not path.is_dir()
    except OSError:
        return False


def interval() -> timedelta:
    current = finished and checked_build == build().get("date", "")
    return DAY if current else RETRY


def claim(manual: bool) -> bool:
    """Record the attempt on disk before any request, so restarts cannot repeat it."""
    global last_attempt, partial, finished, checked_build
    with state_lock():
        sync()
        if last_attempt and now() - last_attempt < (MANUAL if manual else interval()):
            return False
        previous = last_attempt, partial, finished, checked_build
        last_attempt, partial, finished = now(), True, False
        checked_build = build().get("date", "")
        try:
            save()
        except OSError:
            # Nothing ran, so saved results and retry times still apply.
            last_attempt, partial, finished, checked_build = previous
            raise
    return True


def request_check() -> str:
    """Run on the application event loop. Coalesce automatic and manual jobs."""
    sync()
    if not writable():
        return "unwritable"
    if (
        not wake
        or checking
        or wake.is_set()
        or (last_attempt and now() - last_attempt < MANUAL)
    ):
        return "deferred"
    wake.set()
    return "queued"


async def fetch(client, url, query=None):
    async with asyncio.timeout(10):
        async with client.stream(
            "POST" if query else "GET", url, json=query
        ) as response:
            response.raise_for_status()
            body = bytearray()
            # PyPI lists every historical file after the project metadata.
            # Stop at the complete info object for large projects.
            pypi = url.startswith("https://pypi.org/pypi/")
            async for chunk in response.aiter_bytes(65536):
                body.extend(chunk)
                if pypi and len(body) <= 512 * 1024 and body.startswith(b'{"info":'):
                    try:
                        info, _ = json.JSONDecoder().raw_decode(
                            body[8:].decode("utf-8").lstrip()
                        )
                    except ValueError:
                        continue
                    return {"info": info}
                if len(body) > 4 * 1024 * 1024:
                    raise ValueError("Large registry response")
            return json.loads(body)


def advisory(vuln, eco, name, version):
    ref = vuln["id"]
    if not re.fullmatch(r"[\w.-]{1,100}", ref):
        raise ValueError("Invalid advisory ID")
    fixes = set()
    for affected in vuln.get("affected", []):
        package = affected["package"]
        if package["ecosystem"] != eco or canonical(package["name"]) != canonical(name):
            continue
        for interval in affected.get("ranges", []):
            if interval["type"] in ("SEMVER", "ECOSYSTEM"):
                fixes.update(
                    event["fixed"] for event in interval["events"] if "fixed" in event
                )
    aliases = [a for a in vuln.get("aliases", []) if re.fullmatch(r"CVE-\d{4}-\d+", a)]
    severity = vuln.get("database_specific", {}).get("severity") or ", ".join(
        s["score"] for s in vuln.get("severity", [])
    )
    return dict(
        ref=" · ".join([ref, *aliases]),
        name=name,
        version=version,
        severity=severity or "Unknown",
        fixed=", ".join(sorted(fixes)),
        description=(vuln.get("summary") or vuln.get("details") or "")[:600],
        link="https://osv.dev/vulnerability/" + ref,
    )


def identity(row):
    return row["ecosystem"], row["package"], row["installed"] or row["supported"]


ERRORS = (
    httpx.HTTPError,
    TimeoutError,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    RecursionError,
)


async def check_package(client, key):
    eco, name, version = key
    previous = cache.get(key, {})
    result = dict(previous, failed=False, security_failed=False, registry_failed=False)
    url = (
        f"https://pypi.org/pypi/{name}/json"
        if eco == "PyPI"
        else f"https://registry.npmjs.org/{quote(name, safe='')}/latest"
    )
    try:
        info = await fetch(client, url)
        latest = info["info"]["version"] if eco == "PyPI" else info["version"]
        if not re.fullmatch(NUMBER, latest):
            raise ValueError("Non-stable version")
        result.update(latest=latest, updated=now())
    except ERRORS:
        result["failed"] = result["registry_failed"] = True
    try:
        query = {"package": {"ecosystem": eco, "name": name}, "version": version}
        findings = []
        for _ in range(5):
            response = await fetch(client, "https://api.osv.dev/v1/query", query)
            if not isinstance(response, dict) or response.keys() - {
                "vulns",
                "next_page_token",
            }:
                raise ValueError("Unexpected OSV response")
            findings.extend(
                advisory(v, eco, name, version)
                for v in response.get("vulns", [])
                if not v.get("withdrawn")
            )
            if not response.get("next_page_token"):
                result.update(
                    findings=findings,
                    scan=now(),
                    covered=True,
                    coverage=f"OSV · {eco} {version}",
                )
                break
            query["page_token"] = response["next_page_token"]
        else:
            raise ValueError("Incomplete coverage")
    except ERRORS:
        result["failed"] = result["security_failed"] = True
        if findings:
            result.update(
                findings=findings + previous.get("findings", []), covered=False
            )
    cache[key] = result
    return not result["failed"]


async def runtime_releases(client):
    """Do not put any local version or image reference into these requests."""
    complete = True
    for name, url in (
        ("PostgreSQL", "https://www.postgresql.org/versions.json"),
        ("Node.js", "https://nodejs.org/dist/index.json"),
        ("Python", "https://api.github.com/repos/python/cpython/tags?per_page=100"),
    ):
        try:
            records = await fetch(client, url)
            if name == "PostgreSQL":
                releases = [
                    r["major"] + "." + r["latestMinor"]
                    for r in records
                    if r["supported"]
                ]
            elif name == "Node.js":
                releases = [r["version"].removeprefix("v") for r in records]
            else:
                releases = [r["name"].removeprefix("v") for r in records]
            candidates = [v for v in releases if numbers(v)]
            upstream[name] = dict(
                latest=max(candidates, key=numbers),
                updated=now(),
                unsupported_majors={
                    r["major"]
                    for r in records
                    if name == "PostgreSQL" and r["supported"] is False
                },
            )
        except ERRORS:
            complete = False
            upstream[name] = {**upstream.get(name, {}), "failed": True}
    return complete


async def local_evidence():
    global image_rows, ci_findings
    ci_findings = await asyncio.to_thread(audit_findings)
    image_rows = await asyncio.to_thread(images)


async def refresh():
    global partial, last_success
    rows = await asyncio.to_thread(inventory)
    keys = {identity(r) for r in rows if r["ecosystem"] and r.get("public", True)}
    keys = sorted(
        k for k in keys if re.fullmatch(PACKAGE, k[1]) and re.fullmatch(NUMBER, k[2])
    )
    complete = await asyncio.to_thread(refresh_latest_release)
    async with httpx.AsyncClient(
        timeout=5,
        trust_env=False,
        follow_redirects=False,
        headers={"Accept-Encoding": "identity"},
    ) as client:
        complete &= await runtime_releases(client)
        for i in range(0, len(keys), 4):
            batch = await asyncio.gather(
                *(check_package(client, k) for k in keys[i : i + 4])
            )
            complete &= all(batch)
            await asyncio.sleep(0.5)
    partial = not complete
    if complete:
        last_success = now()


async def maintenance_loop():
    global wake, checking, partial, finished
    wake = asyncio.Event()
    manual = False
    try:
        while True:
            blocked = False
            try:
                await local_evidence()
                try:
                    claimed = await asyncio.to_thread(claim, manual)
                except OSError as exc:
                    # Fail closed: without writable state, never send requests.
                    claimed, blocked = False, True
                    logger.warning(
                        "Software checks are not running: Kaya cannot write to its "
                        "data directory (%s)",
                        type(exc).__name__,
                    )
                if claimed:
                    checking = True
                    async with asyncio.timeout(900):
                        await refresh()
                    finished = True
            except Exception as exc:
                partial = finished = True
                logger.warning(
                    "Maintenance refresh incomplete (%s)", type(exc).__name__
                )
            finally:
                # A cancelled run stays unfinished and retries after RETRY.
                if checking:
                    try:
                        with state_lock():
                            save()
                    except OSError:
                        logger.warning("Software check state could not be saved")
                    checking = False
            due = RETRY
            if last_attempt and not blocked:
                due = last_attempt + interval() - now()
            manual = False
            try:
                await asyncio.wait_for(wake.wait(), max(60, due.total_seconds()))
                manual = True
            except TimeoutError:
                pass
            wake.clear()
    finally:
        wake = None


def numbers(value):
    if re.fullmatch(NUMBER, value):
        return tuple(map(int, value.split(".")))
    return ()


def assess(row):
    key = identity(row)
    row = {
        **row,
        **cache.get(key, {}),
        **(upstream.get(row["name"], {}) if not row["ecosystem"] else {}),
    }
    if row["installed"].split(".")[0] in row.get("unsupported_majors", set()):
        row["eol"] = True
    if key in ci_findings:
        row["findings"] = row.get("findings", []) + ci_findings[key]
    version = row["installed"] or (row["supported"] if row.get("locked") else "")
    installed, latest, supported = map(
        numbers, (version, row.get("latest", ""), row["supported"])
    )
    drift = bool(row["installed"] and supported and installed != supported)
    status = "Unknown"
    update = False
    if installed and latest:
        update = latest > installed
        if not update:
            status = "Up to date" if latest == installed else "Ahead of upstream"
        elif installed[0] != latest[0]:
            status = "Major update available"
        elif latest == supported:
            status = "Compatible update available"
        else:
            status = "Minor / patch available"
    if drift and supported > installed and installed and supported[0] == installed[0]:
        update = True
        if status != "Major update available":
            status = "Compatible update available"
    stale = any(
        now() - stamp > DAY + timedelta(hours=1)
        for stamp in (row.get("scan"), row.get("updated"))
        if stamp
    )
    if row.get("base_package"):
        drift = False
    if row["name"] == "Node.js" and installed and row["supported"].endswith(".x"):
        drift = str(installed[0]) != row["supported"].split(".")[0]
    expired_scan = bool(
        row.get("scan") and now() - row["scan"] > DAY + timedelta(hours=1)
    )
    unknown = expired_scan or not row.get("covered") or row.get("security_failed")
    if (stale or row.get("registry_failed")) and status == "Up to date":
        status = "Unknown"
    findings = row.get("findings", [])
    security = "Security status unknown" if unknown else "No known findings"
    if findings:
        security = "Known vulnerability"
        fixed_count = sum(bool(f["fixed"]) for f in findings)
        if fixed_count:
            security = (
                "Security fix available"
                if fixed_count == len(findings)
                else "Some fixes available"
            )
    return dict(
        row,
        drift=drift,
        update=update,
        status=status,
        security=security,
        stale=stale,
        scan_current=not unknown,
        unknown=bool(
            unknown or stale or row.get("failed") or not latest or not row["installed"]
        ),
        concern=bool(findings or row.get("eol") or row.get("unsupported")),
    )


def dashboard(database, version, agents):
    sync()
    extra = [
        component(
            database,
            "Connected database",
            version,
            SUPPORTED_POSTGRES_IMAGE.split(":")[1] if database == "PostgreSQL" else "",
            link="https://www.postgresql.org/docs/release/"
            if database == "PostgreSQL"
            else "https://sqlite.org/changes.html",
            eol=False,
            unsupported=database == "PostgreSQL"
            and bool(version)
            and not version.startswith(f"{SUPPORTED_POSTGRES_MAJOR}."),
        )
    ]
    for agent in sorted(agents) or [""]:
        extra.append(
            component(
                "Kaya Docker Agent",
                "Last remote report" if agent else "No version reported",
                agent,
                build().get("agent", "")[:12],
                link=GITHUB + "Kaya-Docker-Agent/releases",
            )
        )
    containers = image_rows or images(with_reports=False)
    app_scan = next((r for r in containers if r.get("os_packages")), None)
    rows = [assess(row) for row in extra + containers]
    by_package = {}
    if app_scan:
        for issue in app_scan["findings"]:
            by_package.setdefault((issue["name"], issue["version"]), []).append(issue)
    for row in inventory():
        if (
            app_scan
            and row.get("base_package")
            and (row["name"], row["supported"]) in app_scan["os_packages"]
        ):
            row = dict(
                row,
                installed=row["supported"],
                covered=True,
                scan=app_scan["scan"],
                coverage=app_scan["coverage"],
                findings=by_package.get((row["name"], row["supported"]), []),
            )
        rows.append(assess(row))
    settings = get_settings()
    for row in rows:
        configured = {
            "PostgreSQL image": settings.kaya_postgres_image,
            "guacd": settings.kaya_guacd_image,
        }.get(row["name"])
        if configured and re.fullmatch(
            r"(?:postgres|guacamole/guacd):\d{1,4}(?:\.\d{1,4}){1,2}", configured
        ):
            row["configured"] = configured
            row["drift"] = configured != row["supported"]
    rows.sort(key=lambda r: (not r["concern"], not r["drift"], not r["update"]))
    latest_scan = max((r["scan"] for r in rows if r.get("scan")), default=None)
    evidence = last_success or latest_scan
    return dict(
        rows=rows,
        build=build(),
        checking=checking or bool(wake and wake.is_set()),
        partial=partial,
        writable=writable(),
        last=last_success,
        latest_scan=latest_scan,
        attempt=last_attempt,
        stale=bool(evidence and now() - evidence > DAY + timedelta(hours=1)),
        concerns=sum(r["concern"] for r in rows),
        updates=sum(r["update"] for r in rows),
        drift=[r["name"] for r in rows if r["drift"]],
        covered=sum(r["scan_current"] for r in rows),
    )
