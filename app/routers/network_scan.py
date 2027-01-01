"""Network Scan tab of VLAN/IP Manager.

People with VLAN/IP Manager access can see results, and editors can dismiss and restore them. Only an administrator
can start, cancel or schedule a scan, or delete results. Managed records are created only through the ordinary Add IP form.
"""
from datetime import datetime
from ipaddress import IPv4Network
from typing import Annotated, Literal, get_args

from fastapi import APIRouter, Depends, Form, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import Field
from sqlalchemy.orm import Session

from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.db.session import get_db
from app.models.models import NetworkScan, NetworkScanObservation, NetworkScanSchedule, User, VLAN
from app.routers.auth import require_admin, require_editor, require_module_access, require_user
from app.services.audit import write_audit
from app.services.client_ip import client_ip as trusted_client_ip
from app.services.network_scan import (
    HOSTNAME_SETTING,
    MAX_ADDRESSES,
    SCHEDULE_CHOICES,
    STALE_DAYS,
    STAGE_LABELS,
    STATUS_LABELS,
    ScanRefused,
    change_observations,
    latest_scans,
    no_reply_since,
    observation_rows,
    request_cancel,
    request_scan,
    save_schedule,
    schedule_rows,
    usable_range,
    vlan_network,
    wake_worker,
    worker_problem,
)
from app.services.site_settings import get_site_setting

PAGE = "/networking/vlan-ip-manager/network-scan"
PAGE_SIZE = 200
MAX_ID = 2_147_483_647
DONE = {"dismiss": "Dismissed", "restore": "Restored", "delete": "Deleted"}
View = Literal["", "no-reply", "stale", "dismissed"]
NOTICES = {
    "schedule-on": "Automatic scans are on. The first one starts within a few minutes.",
    "schedule-off": "Automatic scans are off for this VLAN.",
    "dismiss": "The addresses were dismissed. You can find them under Dismissed.",
    "restore": "The addresses were put back in the list.",
    "delete": "The scan results were deleted. Your managed records didn't change.",
    "nothing": "Nothing was changed. Select at least one address.",
}
router = APIRouter(prefix=PAGE, dependencies=[Depends(require_module_access("vlan_ip_manager"))])


def _elapsed(scan: NetworkScan) -> str:
    seconds = max(0, int(((scan.completed_at or datetime.utcnow()) - (scan.started_at or scan.queued_at)).total_seconds()))
    return f"{seconds} second{'' if seconds == 1 else 's'}" if seconds < 60 else f"{seconds // 60} min {seconds % 60} s"


def active_payload(db: Session) -> dict | None:
    """The one active scan, in words that the page can show as they are."""
    scan = db.query(NetworkScan).filter(NetworkScan.active_slot.isnot(None)).first()
    if scan is None:
        return None
    vlan = db.get(VLAN, scan.vlan_id)
    title = "Stopping the scan" if scan.cancel_requested else STAGE_LABELS.get(scan.stage or "", "Waiting to start")
    counted = f"{scan.stage_done:,} of {scan.stage_total:,} addresses. " if scan.stage_total else ""
    return {
        "id": scan.id, "vlan_id": scan.vlan_id, "vlan": vlan.name if vlan else "", "title": title,
        "detail": f"{counted}{scan.responded:,} replied so far. Running for {_elapsed(scan)}." if scan.started_at else "It normally starts within a few seconds.",
        "done": scan.stage_done, "total": scan.stage_total, "cancelling": scan.cancel_requested,
    }


def _page(request: Request, db: Session, user: User, vlan: VLAN | None, page: int = 1, view: str = "", *, error: str | None = None, start: str = "", end: str = "", schedule_form: dict | None = None):
    vlans = db.query(VLAN).order_by(VLAN.name.asc()).all()
    if vlan is None:
        vlan = next((row for row in vlans if row.scan_enabled), None) or next((row for row in vlans if row.subnet_cidr), None) or next(iter(vlans), None)
    now = datetime.utcnow()
    network = problem = schedule = None
    rows, total, seen, latest, finished, history = [], 0, 0, None, None, []
    if vlan is not None:
        try:
            network = vlan_network(db, vlan)
        except ScanRefused as exc:
            problem = str(exc)
        query = db.query(NetworkScanObservation).filter_by(vlan_id=vlan.id)
        seen = query.count()
        query = query.filter(NetworkScanObservation.dismissed_at.isnot(None) if view == "dismissed" else NetworkScanObservation.dismissed_at.is_(None))
        if view == "no-reply":
            query = query.filter(NetworkScanObservation.last_result != "responded")
        elif view == "stale":
            query = query.filter(no_reply_since(STALE_DAYS, now))
        total = query.count()
        page = min(page, max(1, -(-total // PAGE_SIZE)))
        observations = query.order_by(NetworkScanObservation.address_number).offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE).all()
        rows = observation_rows(db, vlan, observations, now)
        latest, finished = latest_scans(db, vlan.id)
        history = [
            {"scan": scan, "took": _elapsed(scan) if scan.started_at else ""}
            for scan in db.query(NetworkScan).filter(NetworkScan.vlan_id == vlan.id, NetworkScan.active_slot.is_(None)).order_by(NetworkScan.id.desc())
        ]
    schedules = schedule_rows(db, now)
    schedule = next((row for row in schedules if vlan is not None and row["schedule"].vlan_id == vlan.id), None)
    saved = schedule["schedule"] if schedule else None
    schedule_form = schedule_form or {
        "interval": saved.interval_hours if saved else 0, "start": saved.start_address if saved else "", "end": saved.end_address if saved else "",
    }
    first, last = usable_range(network) if isinstance(network, IPv4Network) else (None, None)
    usable = int(last) - int(first) + 1 if first else 0
    return templates.TemplateResponse(request, "network_scan.html", {
        "user": user, "vlans": vlans, "vlan": vlan, "network": network, "problem": problem, "first": first, "last": last,
        "usable": usable, "needs_range": usable > MAX_ADDRESSES, "max_addresses": MAX_ADDRESSES, "start": start, "end": end,
        "rows": rows, "total": total, "seen": seen, "view": view, "history": history, "stale_days": STALE_DAYS,
        "schedule": schedule, "schedules": schedules, "schedule_form": schedule_form, "schedule_choices": SCHEDULE_CHOICES,
        "worker_problem": worker_problem(db, now), "notice": NOTICES.get(request.query_params.get("notice", "")), "page": page, "pages": max(1, -(-total // PAGE_SIZE)), "page_size": PAGE_SIZE,
        "latest": latest, "finished": finished, "active": active_payload(db), "status_labels": STATUS_LABELS,
        "hostnames_on": get_site_setting(db, HOSTNAME_SETTING) == "1", "error": error, **csrf_context(request),
    }, status_code=409 if error else 200)


def _vlan(db: Session, vlan_id: int) -> VLAN:
    vlan = db.get(VLAN, vlan_id)
    if vlan is None:
        raise HTTPException(status_code=404, detail="VLAN not found.")
    return vlan


def _listed(value: str, options) -> str:
    """Return Kaya's own copy of an allowed value, so that a redirect is never built from the request's text."""
    return next(option for option in options if option == value)


def _audit(db: Session, request: Request, user: User, action: str, entity: str, entity_id: int, detail: str, metadata: dict) -> None:
    """Save the audit record with the change, or save neither."""
    if write_audit(
        db, user, action, entity, str(entity_id), trusted_client_ip(request), detail=detail, metadata=metadata, force=True, commit=False,
    ) is None:
        db.rollback()
        raise HTTPException(status_code=503, detail="This couldn't be recorded in the audit log, so nothing was changed.")


def _scope(scan: NetworkScan) -> dict:
    return {"vlan_id": scan.vlan_id, "subnet": scan.subnet_cidr, "from": scan.start_address, "to": scan.end_address, "addresses": scan.total}


@router.get("")
def network_scan_page(request: Request, vlan_id: int | None = Query(None, ge=1, le=MAX_ID), page: int = Query(1, ge=1, le=100_000), view: View = Query(""), db: Session = Depends(get_db), user=Depends(require_user)):
    return _page(request, db, user, _vlan(db, vlan_id) if vlan_id else None, page, view)


@router.get("/status")
def network_scan_status(db: Session = Depends(get_db), user=Depends(require_user)):
    return JSONResponse({"active": active_payload(db)}, headers={"Cache-Control": "no-store"})


@router.post("/start")
def start_network_scan(
    request: Request, vlan_id: int = Form(..., ge=1, le=MAX_ID), start_address: str = Form("", max_length=45), end_address: str = Form("", max_length=45),
    csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    vlan = _vlan(db, vlan_id)
    vlan_id = vlan.id  # redirect to the stored VLAN, not to the number in the request
    try:
        scan = request_scan(db, vlan, start_address, end_address, user)
    except ScanRefused as exc:
        db.rollback()
        return _page(request, db, user, _vlan(db, vlan_id), error=str(exc), start=start_address, end=end_address)
    _audit(db, request, user, "start", "network_scan", scan.id, f"Started a network scan of {vlan.name}", _scope(scan))
    db.commit()
    wake_worker()
    return RedirectResponse(f"{PAGE}?vlan_id={vlan_id}", status_code=303)


def _schedule_values(schedule: NetworkScanSchedule | None) -> dict | None:
    return schedule and {"every_hours": schedule.interval_hours, "from": schedule.start_address, "to": schedule.end_address}


@router.post("/schedule")
def save_network_scan_schedule(
    request: Request, vlan_id: int = Form(..., ge=1, le=MAX_ID), interval_hours: int = Form(..., ge=0, le=168),
    schedule_start: str = Form("", max_length=45), schedule_end: str = Form("", max_length=45),
    csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    vlan = _vlan(db, vlan_id)
    vlan_id = vlan.id  # redirect to the stored VLAN, not to the number in the request
    before = _schedule_values(db.get(NetworkScanSchedule, vlan_id))
    try:
        after = _schedule_values(save_schedule(db, vlan, interval_hours, schedule_start, schedule_end))
    except ScanRefused as exc:
        db.rollback()
        return _page(request, db, user, _vlan(db, vlan_id), error=str(exc), schedule_form={"interval": interval_hours, "start": schedule_start, "end": schedule_end})
    if before != after:
        _audit(
            db, request, user, "update", "network_scan_schedule", vlan_id, f"Turned automatic network scans {'on' if after else 'off'} for {vlan.name}",
            {"vlan_id": vlan_id, "before": before, "after": after},
        )
        db.commit()
        wake_worker()
    else:
        db.rollback()  # saving the same schedule again must not start another scan
    return RedirectResponse(f"{PAGE}?vlan_id={vlan_id}&notice=schedule-{'on' if after else 'off'}", status_code=303)


@router.post("/observations")
def change_network_scan_observations(
    request: Request, vlan_id: int = Form(..., ge=1, le=MAX_ID), action: Literal["dismiss", "restore", "delete"] = Form(...),
    selected_ids: list[Annotated[int, Field(ge=1, le=MAX_ID)]] = Form(default=[], max_length=PAGE_SIZE), view: View = Form(""),
    csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_editor),
):
    validate_csrf_token(request, csrf_token)
    vlan = _vlan(db, vlan_id)
    vlan_id = vlan.id  # redirect to the stored VLAN, not to the number in the request
    if action == "delete" and user.role != "admin":
        raise PermissionError("Admin access required")
    addresses = change_observations(db, vlan, selected_ids, action)
    if addresses:
        _audit(
            db, request, user, action, "network_scan_observation", vlan_id, f"{DONE[action]} {len(addresses)} network scan result{'' if len(addresses) == 1 else 's'} in {vlan.name}",
            {"vlan_id": vlan_id, "count": len(addresses), "addresses": addresses[:50]},
        )
    db.commit()
    return RedirectResponse(f"{PAGE}?vlan_id={vlan_id}&view={_listed(view, get_args(View))}&notice={_listed(action, DONE) if addresses else 'nothing'}", status_code=303)


@router.post("/{scan_id}/cancel")
def cancel_network_scan(request: Request, scan_id: int = Path(..., ge=1, le=MAX_ID), csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, csrf_token)
    scan = db.get(NetworkScan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    vlan_id = scan.vlan_id
    if scan.active_slot and not scan.cancel_requested and (scan := request_cancel(db, scan_id)):
        _audit(db, request, user, "cancel", "network_scan", scan.id, "Cancelled a network scan", _scope(scan))
    db.commit()
    return RedirectResponse(f"{PAGE}?vlan_id={vlan_id}", status_code=303)
