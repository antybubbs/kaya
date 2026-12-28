import logging
import os
import platform
import shutil
import sys
import re
import time
import json
from datetime import datetime, UTC
from pathlib import Path
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError

from sqlalchemy.orm import Session

from app.core.config import get_settings, sqlite_database_path
from app.core.formatting import human_bytes
from app.core.paths import PACKAGE_ROOT, STATIC_DIR
from app.models.models import (
    AuditLog,
    ComputeHost,
    CustomField,
    HardwareAsset,
    IPAddress,
    Licence,
    ManagedListItem,
    NetworkMonitor,
    RemoteAccess,
    User,
)
from app.db.session import engine
from app.services.version import version_status
from app.services.postgres_diagnostics import collect_postgres_diagnostics

logger = logging.getLogger(__name__)

START = time.monotonic()


def reported_agents(db: Session) -> set[str]:
    versions = (
        db.query(ComputeHost.version)
        .filter(
            ComputeHost.platform == "docker_agent",
            ComputeHost.agent_last_seen_at.isnot(None),
        )
        .distinct()
        .limit(100)
    )
    return {
        m[1]
        for (value,) in versions
        if (m := re.match(r"Agent (v?[0-9][0-9a-zA-Z.-]{0,39}) / Docker ", value or ""))
    }


def backup_time(directory: Path) -> str | None:
    """Only display verified worker records with an existing, size-matched archive."""
    dates = []
    for path in directory.glob("kaya-*.dump.json"):
        try:
            archive = path.with_suffix("")
            if path.is_symlink() or archive.is_symlink() or path.stat().st_size > 16384:
                continue
            record = json.loads(path.read_bytes())
            if (
                record["verification_state"] == "verified"
                and archive.stat().st_size == record["archive_bytes"]
                and re.fullmatch("[a-f0-9]{64}", record["sha256"])
            ):
                date = datetime.fromisoformat(record["created_at"])
                if date.tzinfo and date <= datetime.now(UTC):
                    dates.append(date)
        except (OSError, KeyError, ValueError, TypeError, RecursionError):
            continue
    return max(dates).astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC") if dates else None


def cpu_sample():
    try:
        with Path("/proc/stat").open() as stream:
            ticks = list(map(int, stream.readline().split()[1:9]))
        return sum(ticks), ticks[3] + ticks[4]
    except (OSError, ValueError, IndexError):
        return 0, 0


_cpu_previous = cpu_sample()


def cpu_usage() -> int | None:
    """Average active ticks since the previous About sample."""
    global _cpu_previous
    start, idle = _cpu_previous
    end, rest = cpu_sample()
    if not start or end <= start:
        _cpu_previous = (end, rest)
        return None
    if end - start >= max(1, os.cpu_count() or 1) * 100:
        _cpu_previous = (end, rest)
    return max(0, min(100, round(100 * (1 - (rest - idle) / (end - start)))))


def directory_size(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        return path.stat().st_size
    total = 0
    for item in path.rglob("*"):
        try:
            if item.is_file():
                total += item.stat().st_size
        except OSError:
            continue
    return total


def sqlite_path(database_url: str) -> Path | None:
    return sqlite_database_path(database_url)


def database_identity() -> dict[str, str]:
    url = make_url(get_settings().database_url)
    if engine.dialect.name == "sqlite":
        return {"engine": "SQLite", "database": "local file"}
    if engine.dialect.name == "postgresql":
        return {
            "engine": "PostgreSQL",
            "host": url.host or "unknown",
            "database": url.database or "unknown",
        }
    return {"engine": engine.dialect.name, "database": url.database or "unknown"}


def database_version() -> str:
    with engine.connect() as connection:
        return str(
            connection.exec_driver_sql(
                "SELECT version()"
                if engine.dialect.name == "postgresql"
                else "select sqlite_version()"
            ).scalar_one()
        )


def proc_first_value(path: Path, prefix: str) -> str | None:
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith(prefix):
                return line.split(":", 1)[1].strip()
    except OSError:
        return None
    return None


def memory_info() -> dict[str, str | int | None]:
    meminfo = Path("/proc/meminfo")
    total = proc_first_value(meminfo, "MemTotal")
    available = proc_first_value(meminfo, "MemAvailable")
    if not total:
        return {"total": "unknown", "available": "unknown", "used": "unknown"}
    total_kb = int(total.split()[0])
    available_kb = int(available.split()[0]) if available else 0
    used_kb = max(total_kb - available_kb, 0)
    return {
        "percent": round(100 * used_kb / total_kb) if total_kb and available else None,
        "total": human_bytes(total_kb * 1024),
        "available": human_bytes(available_kb * 1024),
        "used": human_bytes(used_kb * 1024),
    }


def uptime(seconds=None) -> str:
    try:
        seconds = (
            seconds
            if seconds is not None
            else float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
        )
    except (OSError, ValueError, IndexError):
        return "unknown"
    days = int(seconds // 86400)
    hours = int((seconds % 86400) // 3600)
    minutes = int((seconds % 3600) // 60)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def cpu_info() -> dict[str, str | int]:
    model = (
        proc_first_value(Path("/proc/cpuinfo"), "model name")
        or platform.processor()
        or "unknown"
    )
    try:
        load_average = " / ".join(f"{value:.2f}" for value in os.getloadavg())
    except (AttributeError, OSError):
        load_average = "unknown"
    return {
        "model": model,
        "architecture": platform.machine() or "unknown",
        "logical_cores": os.cpu_count() or 0,
        "load_average": load_average,
    }


def disk_info(path: Path) -> dict[str, str | int | None]:
    target = path if path.exists() else Path("/")
    try:
        total, used, free = shutil.disk_usage(target)
    except OSError:
        return {"total": "unknown", "used": "unknown", "free": "unknown"}
    return {
        "percent": round(100 * used / total) if total else None,
        "total": human_bytes(total),
        "used": human_bytes(used),
        "free": human_bytes(free),
    }


def storage_rows(database_size_bytes: int | None = None) -> list[dict[str, str]]:
    settings = get_settings()
    db_path = sqlite_path(settings.database_url)
    upload_path = Path(settings.upload_dir)
    data_path = db_path.parent if db_path else Path(settings.data_dir)
    static_path = STATIC_DIR
    app_path = PACKAGE_ROOT
    rows = [
        {
            "label": "Database",
            "size": (
                human_bytes(directory_size(db_path))
                if db_path
                else human_bytes(database_size_bytes)
                if database_size_bytes is not None
                else "unavailable"
            ),
        },
        {"label": "Uploads", "size": human_bytes(directory_size(upload_path))},
        {"label": "Data directory", "size": human_bytes(directory_size(data_path))},
        {"label": "Static assets", "size": human_bytes(directory_size(static_path))},
        {"label": "Application files", "size": human_bytes(directory_size(app_path))},
    ]
    return rows


def module_counts(db: Session) -> list[dict[str, str | int]]:
    return [
        {"label": "License Keys", "count": db.query(Licence).count()},
        {"label": "IP Addresses", "count": db.query(IPAddress).count()},
        {"label": "Hardware Assets", "count": db.query(HardwareAsset).count()},
        {"label": "Network Monitors", "count": db.query(NetworkMonitor).count()},
        {"label": "Remote Records", "count": db.query(RemoteAccess).count()},
        {"label": "Users", "count": db.query(User).count()},
        {"label": "Custom Fields", "count": db.query(CustomField).count()},
        {"label": "Categories", "count": db.query(ManagedListItem).count()},
        {"label": "Audit Logs", "count": db.query(AuditLog).count()},
    ]


def collect_about(db: Session, tab: str = "diagnostics") -> dict:
    settings = get_settings()
    if tab == "sessions":
        return {}
    if tab == "components":
        database = database_identity()["engine"]
        try:
            with engine.connect() as connection:
                raw = str(
                    connection.exec_driver_sql(
                        "SHOW server_version"
                        if database == "PostgreSQL"
                        else "SELECT sqlite_version()"
                    ).scalar_one()
                )
                observed = raw.split()[0]
        except SQLAlchemyError:
            observed = ""
        return {
            "app": {"database": database},
            "database_version": observed,
            "version": version_status(),
        }
    version = version_status()
    db_path = sqlite_path(settings.database_url)
    data_path = db_path.parent if db_path else Path(settings.data_dir)
    try:
        postgres_diagnostics = collect_postgres_diagnostics(
            engine, Path(settings.postgres_backup_dir)
        )
    except Exception as exc:
        logger.warning(
            "about postgres diagnostics unavailable error=%s", type(exc).__name__
        )
        postgres_diagnostics = {
            "available": False,
            "reason": "PostgreSQL diagnostics unavailable",
        }
    database_size_bytes = (
        postgres_diagnostics.get("database_bytes")
        if postgres_diagnostics.get("available")
        else None
    )
    if postgres_diagnostics.get("largest_indexes"):
        postgres_diagnostics["largest_index_size"] = human_bytes(
            postgres_diagnostics["largest_indexes"][0]["bytes"]
        )
    if tab == "overview":
        size = directory_size(db_path) if db_path else database_size_bytes
        storage = [
            {
                "label": "Database",
                "size": human_bytes(size) if size is not None else "unavailable",
            }
        ]
    else:
        storage = storage_rows(database_size_bytes)
    cpu = cpu_info()
    cpu["percent"] = cpu_usage()
    database = database_identity()["engine"]
    pg_num = postgres_diagnostics.get("server_version_num")
    db_version = (
        f"{pg_num // 10000}.{pg_num % 10000}"
        if pg_num
        else database_version()
        if database == "SQLite"
        else ""
    )
    return {
        "database_version": db_version,
        "backup": backup_time(Path(settings.postgres_backup_dir))
        if database == "PostgreSQL"
        else None,
        "app_uptime": uptime(time.monotonic() - START),
        "version": version,
        "app": {
            "name": settings.app_name,
            "environment": settings.app_env,
            "repository": settings.github_repo,
            "database": database,
        },
        "system": {
            "hostname": platform.node() or "unknown",
            "os": f"{platform.system()} {platform.release()}".strip(),
            "platform": platform.platform(),
            "uptime": uptime(),
            "executable": Path(sys.executable).name,
        },
        "cpu": cpu,
        "memory": memory_info(),
        "disk": disk_info(data_path),
        "storage_rows": storage,
        "module_counts": module_counts(db) if tab == "diagnostics" else [],
        "postgres_diagnostics": postgres_diagnostics,
    }
