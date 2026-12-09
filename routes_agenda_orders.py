"""Internal, authenticated recovery endpoint for paid DYANA Agenda orders."""
from __future__ import annotations

import hmac
import os
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, status

from astrobot_auth import agenda_orders
from astrobot_auth.agenda_order_worker import process_paid_agenda_order


router = APIRouter(prefix="/internal/agenda-orders", tags=["internal"])


def _authorized(secret: str | None) -> bool:
    expected = os.getenv("AGENDA_RESUME_SECRET")
    return bool(expected and secret and hmac.compare_digest(expected, secret))


def _active_lease(order: dict[str, object]) -> bool:
    if order.get("generation_status") != "generating":
        return False
    raw_expiry = order.get("generation_lease_expires_at")
    if not isinstance(raw_expiry, str) or not raw_expiry.strip():
        return False
    try:
        expiry = datetime.fromisoformat(raw_expiry.replace("Z", "+00:00"))
    except ValueError:
        # A malformed database timestamp must not permit a concurrent resume.
        return True
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return expiry > datetime.now(timezone.utc)


def _worker_paths() -> tuple[str, str]:
    checkpoint_root = str(os.getenv("AGENDA_CHECKPOINT_ROOT") or "").strip()
    output_root = str(os.getenv("AGENDA_OUTPUT_ROOT") or "").strip()
    if not checkpoint_root or not output_root:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Agenda worker storage non configurato",
        )
    return checkpoint_root, output_root


@router.post("/{order_id}/resume", status_code=status.HTTP_202_ACCEPTED)
def resume_agenda_order(
    order_id: str,
    background_tasks: BackgroundTasks,
    x_agenda_resume_secret: str | None = Header(default=None),
):
    """Queue a resumable paid order; the worker performs the atomic SQL claim."""
    if not _authorized(x_agenda_resume_secret):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")

    order = agenda_orders.get_agenda_order_for_admin(order_id)
    if not isinstance(order, dict):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ordine Agenda non trovato")
    if order.get("payment_status") != "paid":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Ordine Agenda non pagato")
    if order.get("generation_status") == "completed" or order.get("pdf_status") == "ready":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Ordine Agenda gia completato")
    if _active_lease(order):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Generazione Agenda gia in corso")
    if int(order.get("generation_attempts") or 0) > 1:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Ordine Agenda non riacquisibile")

    checkpoint_root, output_root = _worker_paths()
    background_tasks.add_task(
        process_paid_agenda_order,
        order_id,
        checkpoint_root=checkpoint_root,
        output_root=output_root,
    )
    return {"status": "queued", "order_id": order_id}
