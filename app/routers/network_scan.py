"""Network Scan tab of VLAN/IP Manager.

People with VLAN/IP Manager access can see results. Only an administrator can start or cancel a scan, and
managed records are created only through the ordinary Add IP form.
"""
from datetime import datetime
from ipaddress import IPv4Network

from fastapi import APIRouter, Depends, Form, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.db.session import get_db
from app.models.models import NetworkScan, NetworkScanObservation, User, VLAN
from app.routers.auth import require_admin, require_module_access, require_user
from app.services.audit import write_audit
from app.services.client_ip import client_ip as trusted_client_ip
from app.services.network_scan import (
    HOSTNAME_SETTING,
    MAX_ADDRESSES,
    STAGE_LABELS,
    STATUS_LABELS,
    ScanRefused,
    latest_scans,
    observation_rows,
    request_cancel,
    request_scan,
    usable_range,
    vlan_network,
    wake_worker,
)
from app.services.site_settings import get_site_setting

PAGE = "/networking/vlan-ip-manager/network-scan"
PAGE_SIZE = 200
MAX_ID = 2_147_483_647
router = APIRouter(prefix=PAGE, dependencies=[Depends(require_module_access("vlan_ip_manager"))])


def _elapsed(scan: NetworkScan) -> str:
    seconds = max(0, int((datetime.utcnow() - (scan.started_at or scan.queued_at)).total_seconds()))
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


def _page(request: Request, db: Session, user: User, vlan: VLAN | None, page: int = 1, *, error: str | None = None, start: str = "", end: str = ""):
    vlans = db.query(VLAN).order_by(VLAN.name.asc()).all()
    if vlan is None:
        vlan = next((row for row in vlans if row.scan_enabled), next(iter(vlans), None))
    network = problem = None
    rows, total, latest, finished = [], 0, None, None
    if vlan is not None:
        try:
            network = vlan_network(db, vlan)
        except ScanRefused as exc:
            problem = str(exc)
        query = db.query(NetworkScanObservation).filter_by(vlan_id=vlan.id)
        total = query.count()
        page = min(page, max(1, -(-total // PAGE_SIZE)))
        observations = query.order_by(NetworkScanObservation.address_number).offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE).all()
        rows = observation_rows(db, vlan, observations)
        latest, finished = latest_scans(db, vlan.id)
    first, last = usable_range(network) if isinstance(network, IPv4Network) else (None, None)
    usable = int(last) - int(first) + 1 if first else 0
    return templates.TemplateResponse(request, "network_scan.html", {
        "user": user, "vlans": vlans, "vlan": vlan, "network": network, "problem": problem, "first": first, "last": last,
        "usable": usable, "needs_range": usable > MAX_ADDRESSES, "max_addresses": MAX_ADDRESSES, "start": start, "end": end,
        "rows": rows, "total": total, "page": page, "pages": max(1, -(-total // PAGE_SIZE)), "page_size": PAGE_SIZE,
        "latest": latest, "finished": finished, "active": active_payload(db), "status_labels": STATUS_LABELS,
        "hostnames_on": get_site_setting(db, HOSTNAME_SETTING) == "1", "error": error, **csrf_context(request),
    }, status_code=409 if error else 200)


def _vlan(db: Session, vlan_id: int) -> VLAN:
    vlan = db.get(VLAN, vlan_id)
    if vlan is None:
        raise HTTPException(status_code=404, detail="VLAN not found.")
    return vlan


def _audit(db: Session, request: Request, user: User, action: str, scan: NetworkScan, detail: str) -> None:
    """Save the audit record with the change, or save neither."""
    if write_audit(
        db, user, action, "network_scan", str(scan.id), trusted_client_ip(request), detail=detail,
        metadata={"vlan_id": scan.vlan_id, "subnet": scan.subnet_cidr, "from": scan.start_address, "to": scan.end_address, "addresses": scan.total},
        force=True, commit=False,
    ) is None:
        db.rollback()
        raise HTTPException(status_code=503, detail="This couldn't be recorded in the audit log, so nothing was changed.")


@router.get("")
def network_scan_page(request: Request, vlan_id: int | None = Query(None, ge=1, le=MAX_ID), page: int = Query(1, ge=1, le=100_000), db: Session = Depends(get_db), user=Depends(require_user)):
    return _page(request, db, user, _vlan(db, vlan_id) if vlan_id else None, page)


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
    try:
        scan = request_scan(db, vlan, start_address, end_address, user)
    except ScanRefused as exc:
        db.rollback()
        return _page(request, db, user, _vlan(db, vlan_id), error=str(exc), start=start_address, end=end_address)
    _audit(db, request, user, "start", scan, f"Started a network scan of {vlan.name}")
    db.commit()
    wake_worker()
    return RedirectResponse(f"{PAGE}?vlan_id={vlan_id}", status_code=303)


@router.post("/{scan_id}/cancel")
def cancel_network_scan(request: Request, scan_id: int = Path(..., ge=1, le=MAX_ID), csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, csrf_token)
    scan = db.get(NetworkScan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    vlan_id = scan.vlan_id
    if scan.active_slot and not scan.cancel_requested and (scan := request_cancel(db, scan_id)):
        _audit(db, request, user, "cancel", scan, "Cancelled a network scan")
    db.commit()
    return RedirectResponse(f"{PAGE}?vlan_id={vlan_id}", status_code=303)
