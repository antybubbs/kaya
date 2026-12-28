"""Release inputs, observed versions and offline image evidence for About."""

import json
import logging
import platform
import re
import subprocess
from datetime import UTC, datetime
from functools import lru_cache
from importlib import metadata, util
from pathlib import Path

from app.core.paths import PROJECT_ROOT, STATIC_DIR
from app.db.platform_compatibility import SUPPORTED_POSTGRES_IMAGE

logger = logging.getLogger(__name__)
BUILD = PROJECT_ROOT / "software-build.json"
SCANS = Path("/etc/kaya/scans")
NUMBER = r"\d{1,9}(?:\.\d{1,9}){1,4}"
PACKAGE = r"(?:@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]{0,100}"
IMAGES = {
    "kaya": "Kaya image",
    "agent": "Docker Agent image",
    "postgres": "PostgreSQL image",
    "guacd": "guacd",
}
GITHUB = "https://github.com/antybubbs/"


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def guacd_version() -> str:
    compose = PROJECT_ROOT / "docker-compose.yml"
    if compose.is_file():
        match = re.search(r"guacamole/guacd:(\d+\.\d+\.\d+)", compose.read_text())
        if match:
            return match[1]
    return ""


def build_snapshot(commit: str, agent: str) -> dict:
    """Called only inside the final Docker build stage, never on the host."""
    packages = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Package} ${Version}\\n"],
        text=True,
    )
    return {
        "guacd": guacd_version(),
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "commit": commit if re.fullmatch("[a-f0-9]{7,40}", commit) else "",
        "agent": agent if re.fullmatch("[a-f0-9]{40}", agent) else "",
        "python": {canonical(p.name): p.version for p in metadata.distributions()},
        "base": dict(line.split() for line in packages.splitlines()),
    }


@lru_cache
def build() -> dict:
    return json.loads(BUILD.read_bytes()) if BUILD.is_file() else {}


def component(
    name,
    purpose,
    installed="",
    supported="",
    ecosystem="",
    package="",
    link="",
    **extra,
):
    if ecosystem == "PyPI":
        link = f"https://pypi.org/project/{package}/#history"
    if ecosystem == "npm":
        link = f"https://www.npmjs.com/package/{package}?activeTab=versions"
    return dict(
        name=name,
        purpose=purpose,
        installed=installed,
        supported=supported,
        ecosystem=ecosystem,
        package=package,
        link=link,
        **extra,
    )


@lru_cache
def inventory() -> list[dict]:
    """Only shipped package identities can enter the outbound check queue."""
    source = (PROJECT_ROOT / "Dockerfile").read_text()
    python = re.search(r"FROM python:([\d.]+)", source)[1]
    node = re.search(r"FROM node:(\d+)", source)[1]
    try:
        runtime = (
            subprocess.check_output(
                ["node", "--version"], timeout=2, text=True, stderr=subprocess.DEVNULL
            )
            .strip()
            .lstrip("v")
        )
    except (OSError, subprocess.SubprocessError):
        runtime = ""
    rows = [
        component(
            "Python",
            "Application runtime",
            platform.python_version(),
            python,
            link="https://www.python.org/downloads/",
        ),
        component(
            "Node.js",
            "Remote Manager runtime",
            runtime,
            node + ".x",
            link="https://nodejs.org/en/download/releases/",
        ),
    ]
    pins = {
        canonical(k): v
        for k, v in re.findall(
            r"^([\w.-]+)(?:\[.*?\])?==(\S+)",
            (PROJECT_ROOT / "requirements.txt").read_text(),
            re.M,
        )
    }
    names = build().get("python", {}) | pins
    # A source checkout may share its Python environment with other projects.
    # Only follow installed dependencies selected by Kaya's declared extras.
    pending = list(names)
    if not build() and util.find_spec("packaging"):
        from packaging.requirements import Requirement

        roots = (PROJECT_ROOT / "requirements.txt").read_text().splitlines()
        queue = [
            Requirement(line) for line in roots if line and not line.startswith("#")
        ]
        visited = set()
        while queue:
            requirement = queue.pop()
            package = canonical(requirement.name)
            key = (package, tuple(sorted(requirement.extras)))
            if key in visited:
                continue
            visited.add(key)
            try:
                dependencies = metadata.requires(package) or []
            except metadata.PackageNotFoundError:
                continue
            pending.append(package)
            for text in dependencies:
                dependency = Requirement(text)
                if not dependency.marker or any(
                    dependency.marker.evaluate({"extra": extra})
                    for extra in {"", *requirement.extras}
                ):
                    queue.append(dependency)
    for name in sorted(set(pending)):
        if not re.fullmatch(PACKAGE, name):
            continue
        try:
            actual = metadata.version(name)
        except metadata.PackageNotFoundError:
            actual = ""
        rows.append(
            component(
                name,
                "Python dependency" if name in pins else "Transitive Python dependency",
                actual,
                names.get(name, ""),
                "PyPI",
                name,
                public=name in names,
                locked=not actual,
            )
        )
    lock = json.loads((PROJECT_ROOT / "package-lock.json").read_bytes())["packages"]
    for path, item in lock.items():
        if not path:
            continue
        name = path.split("node_modules/")[-1]
        if (
            not re.fullmatch(PACKAGE, name)
            or ".." in path.split("/")
            or not path.startswith("node_modules/")
        ):
            continue
        manifest = PROJECT_ROOT / path / "package.json"
        kind = "Build / test lock" if item.get("dev") else "Remote Manager dependency"
        actual = (
            json.loads(manifest.read_bytes())["version"] if manifest.is_file() else ""
        )
        rows.append(
            component(
                name, kind, actual, item["version"], "npm", name, locked=not actual
            )
        )
    vendor = STATIC_DIR / "vendor"
    for path in sorted(vendor.rglob("*.js")):
        name = path.name.split(".")[0]
        version = ""
        if name in ("highlight", "echarts"):
            match = re.search(
                r'(?:versionString|\.version)="([\d.]+)"',
                path.read_text(encoding="utf8"),
            )
            version = match[1] if match else ""
            package = "highlight.js" if name == "highlight" else name
            rows.append(
                component(
                    package, "Bundled browser library", version, version, "npm", package
                )
            )
        elif name == "guacamole-common":
            api = re.search(r'API_VERSION="([\d.]+)"', path.read_text(encoding="utf8"))
            rows.append(
                component(
                    "Guacamole",
                    "Bundled browser client" + (f" · API {api[1]}" if api else ""),
                    link="https://guacamole.apache.org/releases/",
                )
            )
        else:
            rows.append(
                component(
                    name,
                    "Bundled browser library",
                    link="https://github.com/xtermjs/xterm.js/releases"
                    if path.parent.name == "xterm"
                    else "",
                )
            )
    for name, version in build().get("base", {}).items():
        rows.append(
            component(
                name,
                "Kaya container · Debian build inventory",
                supported=version,
                base_package=True,
                link="https://packages.debian.org/bookworm/" + name,
            )
        )
    return rows


def load_report(path: Path) -> dict:
    if (
        path.is_symlink()
        or not path.is_file()
        or path.stat().st_size > 32 * 1024 * 1024
    ):
        raise ValueError("Unavailable report")
    return json.loads(path.read_bytes())


def image_scan(key: str, root: Path) -> dict:
    """Administrator-mounted Trivy evidence must match a deployed image ID."""
    expected = load_report(root / "deployed.json")[key]
    report = load_report(root / key / "trivy.json")
    if (
        not re.fullmatch("sha256:[a-f0-9]{64}", expected)
        or report["Metadata"]["ImageID"] != expected
    ):
        raise ValueError("Image identity mismatch")
    scanned = datetime.fromisoformat(report["CreatedAt"].replace("Z", "+00:00"))
    if scanned > datetime.now(UTC):
        raise ValueError("Future scan")
    os_info = report["Metadata"].get("OS") or {}
    findings = []
    covered = False
    os_packages = set()
    for result in report["Results"]:
        covered |= bool(result.get("Packages"))
        if result.get("Class") == "os-pkgs" and key == "kaya":
            for package in result.get("Packages") or []:
                if isinstance(package.get("Name"), str) and isinstance(
                    package.get("Version"), str
                ):
                    # Trivy separates Debian epochs and revisions. Compare the
                    # complete dpkg version, including downstream patch suffixes.
                    version = package["Version"]
                    if package.get("Epoch"):
                        version = f"{package['Epoch']}:{version}"
                    if package.get("Release"):
                        version += f"-{package['Release']}"
                    os_packages.add((package["Name"], version))
        # Go advisories commonly name "stdlib"; retain the affected binary,
        # never the filesystem path from the image.
        target = Path(result.get("Target", "")).name
        binary = (
            target
            if result.get("Type") == "gobinary"
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", target)
            else ""
        )
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln["PkgName"], str) or not isinstance(
                vuln["InstalledVersion"], str
            ):
                raise ValueError("Invalid package identity")
            ref = vuln["VulnerabilityID"]
            if not re.fullmatch(r"[\w.:-]{1,100}", ref):
                raise ValueError("Malformed advisory")
            findings.append(
                dict(
                    ref=ref,
                    name=f"{binary} · {vuln['PkgName']}" if binary else vuln["PkgName"],
                    version=vuln["InstalledVersion"],
                    description=(vuln.get("Title") or vuln.get("Description") or "")[
                        :600
                    ],
                    severity=vuln.get("Severity", "Unknown"),
                    fixed=vuln.get("FixedVersion", ""),
                    status=vuln.get("Status", ""),
                    link=(
                        "https://nvd.nist.gov/vuln/detail/"
                        if ref.startswith("CVE-")
                        else "https://osv.dev/vulnerability/"
                    )
                    + ref,
                )
            )
    coverage = f"Trivy · {os_info.get('Family', '')} {os_info.get('Name', '')} · {expected[:19]}…"
    try:
        sbom = load_report(root / key / "sbom.cdx.json")
        properties = sbom["metadata"]["component"]["properties"]
        if sbom["bomFormat"] == "CycloneDX" and any(
            p.get("value") == expected and p.get("name", "").endswith("ImageID")
            for p in properties
        ):
            coverage += f" · CycloneDX {len(sbom['components'])} entries"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        logger.debug("No matching CycloneDX supplement")
    return dict(
        findings=findings,
        os_packages=os_packages,
        scan=scanned,
        covered=covered,
        eol=os_info.get("EOSL") is True,
        base=f"{os_info.get('Family', '')} {os_info.get('Name', '')}".strip().title(),
        coverage=coverage,
        installed=expected[:19] + "…",
    )


def images(root: Path = SCANS, *, with_reports=True) -> list[dict]:
    rows = []
    guacd = build().get("guacd") or guacd_version()
    for key, name in IMAGES.items():
        try:
            evidence = image_scan(key, root) if with_reports else {}
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            RecursionError,
        ):
            evidence = {}
        purpose = {
            "kaya": "Application, gateway, flow collector and secret initialiser",
            "agent": "Remote collector",
            "postgres": "Database container",
            "guacd": "Remote desktop proxy",
        }[key]
        rows.append(
            component(
                name,
                purpose,
                supported={
                    "postgres": SUPPORTED_POSTGRES_IMAGE,
                    "guacd": "guacamole/guacd:" + guacd if guacd else "",
                    "kaya": build().get("commit", "")[:12],
                    "agent": build().get("agent", "")[:12],
                }.get(key, ""),
                link={
                    "guacd": "https://guacamole.apache.org/releases/",
                    "postgres": "https://www.postgresql.org/docs/release/",
                    "agent": GITHUB + "Kaya-Docker-Agent/releases",
                    "kaya": GITHUB + "Kaya/releases",
                }[key],
                **evidence,
            )
        )
    return rows


def audit_findings(root: Path = SCANS) -> dict:
    """Supplement OSV with positive CI evidence from the exact source commit."""
    commit = build().get("commit")
    if not commit:
        return {}
    results = {}
    for tool in ("pip", "npm"):
        try:
            source = load_report(root / f"{tool}-source.json")
            if source["commit"] != commit:
                continue
            scanned = datetime.fromisoformat(source["scanned"].replace("Z", "+00:00"))
            if scanned > datetime.now(UTC):
                continue
            data = load_report(root / f"{tool}-audit.json")
            if tool == "pip":
                for dep in data["dependencies"]:
                    name = canonical(dep["name"])
                    version = dep["version"]
                    for issue in dep.get("vulns", []):
                        ref = issue["id"]
                        if not re.fullmatch(r"[\w.-]{1,100}", ref):
                            continue
                        results.setdefault(("PyPI", name, version), []).append(
                            dict(
                                name=name,
                                version=version,
                                ref=ref,
                                link="https://osv.dev/vulnerability/" + ref,
                                severity="Unknown",
                                description=issue.get("description", "")[:600],
                                fixed=", ".join(issue.get("fix_versions", [])),
                                source="pip-audit",
                                scanned=scanned,
                            )
                        )
            else:
                lock = json.loads((PROJECT_ROOT / "package-lock.json").read_bytes())[
                    "packages"
                ]
                for name, entry in data["vulnerabilities"].items():
                    versions = {
                        lock[node]["version"] for node in entry["nodes"] if node in lock
                    }
                    for issue in entry["via"]:
                        if not isinstance(issue, dict):
                            continue
                        url = issue["url"]
                        if not re.fullmatch(
                            r"https://github\.com/advisories/GHSA-[a-z0-9-]+", url
                        ):
                            continue
                        for version in versions:
                            results.setdefault(("npm", name, version), []).append(
                                dict(
                                    name=name,
                                    version=version,
                                    ref=url.split("/")[-1],
                                    link=url,
                                    severity=issue["severity"],
                                    description=issue["title"][:600],
                                    # npm audit names no version, only that one exists.
                                    fixed="a newer version"
                                    if entry.get("fixAvailable")
                                    else "",
                                    source="npm audit",
                                    scanned=scanned,
                                )
                            )
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            RecursionError,
        ):
            logger.debug("No matching %s audit", tool)
    return results
