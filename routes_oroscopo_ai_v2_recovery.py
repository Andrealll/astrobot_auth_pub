"""Recupero autorizzato dei report Oroscopo AI V2 gia' persistiti."""

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from astrobot_auth.credits_logic import load_user_credits_state
from astrobot_auth.oroscopo_ai_v2_unlock import unlock_oroscopo_ai_v2_with_credits
from astrobot_auth.report_history import get_report_history_by_id
from auth.billing.emails import _send_oroscopo_ai_v2_premium_report_email
from auth.billing.routes_billing import create_oroscopo_ai_v2_guest_checkout
from routes_tema_ai_v2_billing import (
    TemaAiV2UserContext,
    _is_guest,
    get_current_tema_ai_v2_user,
)


router = APIRouter(prefix="/billing", tags=["billing"])
logger = logging.getLogger(__name__)

OROSCOPO_AI_V2_FEATURE = "oroscopo_ai_v2"


class OroscopoAiV2UnlockRequest(BaseModel):
    report_id: str

    class Config:
        extra = "forbid"


class OroscopoAiV2GuestCheckoutRequest(BaseModel):
    report_id: str
    attribution: Any = None

    class Config:
        extra = "forbid"


def _get_owned_oroscopo_ai_v2_report(
    report_id: str,
    user: TemaAiV2UserContext,
) -> dict[str, Any]:
    """Recupera il solo report Oroscopo V2 posseduto dal soggetto JWT."""
    report = get_report_history_by_id(report_id)
    if not isinstance(report, dict):
        raise HTTPException(status_code=404, detail="Report non trovato.")
    if report.get("feature") != OROSCOPO_AI_V2_FEATURE:
        raise HTTPException(status_code=404, detail="Report non trovato.")

    if _is_guest(user):
        request_json = report.get("request_json") or {}
        if (
            report.get("user_id") is not None
            or not isinstance(request_json, dict)
            or request_json.get("owner_sub") != user.sub
        ):
            raise HTTPException(status_code=403, detail="Report non autorizzato.")
    elif report.get("user_id") != user.sub:
        report_email = str(report.get("email") or "").strip().lower()
        if report.get("user_id") is not None or not user.email or report_email != user.email:
            raise HTTPException(status_code=403, detail="Report non autorizzato.")
    return report


def _persisted_report_part_or_error(report: dict[str, Any], key: str) -> dict[str, Any]:
    report_json = report.get("report_json") or {}
    value = report_json.get(key) if isinstance(report_json, dict) else None
    if not isinstance(value, dict):
        raise HTTPException(status_code=500, detail="Report Oroscopo V2 salvato non valido.")
    return value


def _public_response_metadata(report: dict[str, Any]) -> dict[str, Any]:
    """Return only explicitly persisted planner metadata, if older reports have it."""
    report_json = report.get("report_json") or {}
    value = report_json.get("public_metadata") if isinstance(report_json, dict) else None
    if not isinstance(value, dict):
        return {}
    scope, period = value.get("scope"), value.get("period")
    if not isinstance(scope, str) or not isinstance(period, dict):
        return {}
    start, end, subperiods = period.get("start_date"), period.get("end_date"), period.get("subperiods")
    if not isinstance(start, str) or not isinstance(end, str) or not isinstance(subperiods, list):
        return {}
    public_subperiods = []
    for item in subperiods:
        item_range = item.get("date_range") if isinstance(item, dict) else None
        if not isinstance(item_range, dict):
            return {}
        code, label = item.get("code"), item.get("label")
        item_start, item_end = item_range.get("start"), item_range.get("end")
        if not all(isinstance(field, str) and field for field in (code, label, item_start, item_end)):
            return {}
        public_subperiods.append({"code": code, "label": label, "date_range": {"start": item_start, "end": item_end}})
    return {"scope": scope, "period": {"start_date": start, "end_date": end, "subperiods": public_subperiods}}


def _send_oroscopo_ai_v2_credits_unlock_notification(report: dict[str, Any]) -> None:
    """Best-effort only: an email failure never changes a confirmed unlock."""
    try:
        email = str(report.get("email") or "").strip().lower()
        lang = "en" if str(report.get("lang") or "it").strip().lower() == "en" else "it"
        report_id = str(report.get("id") or "").strip()
        if not email or "@" not in email or "." not in email or not report_id:
            raise RuntimeError("Dati email Oroscopo V2 non validi")
        _send_oroscopo_ai_v2_premium_report_email(email, lang, report_id, report)
    except Exception:
        logger.exception("[OROSCOPO_AI_V2] Crediti unlock email failed report_id=%r", report.get("id"))


@router.get("/oroscopo-ai-v2/reports/{report_id}")
def recover_oroscopo_ai_v2_report(
    report_id: str,
    user: TemaAiV2UserContext = Depends(get_current_tema_ai_v2_user),
):
    """Restituisce solo la vista consentita del report Oroscopo V2 gia' salvato."""
    report = _get_owned_oroscopo_ai_v2_report(report_id, user)
    tier = report.get("tier")
    if tier == "premium":
        return {
            "report_id": report["id"],
            "tier": "premium",
            "full_report": _persisted_report_part_or_error(report, "full_report"),
            **_public_response_metadata(report),
        }
    if tier == "free":
        return {
            "report_id": report["id"],
            "tier": "free",
            "locked_report": _persisted_report_part_or_error(report, "locked_report"),
            **_public_response_metadata(report),
        }
    raise HTTPException(status_code=409, detail="Tier report non valido.")


@router.post("/guest-orders/oroscopo-ai-v2/checkout")
def create_oroscopo_ai_v2_checkout(
    body: OroscopoAiV2GuestCheckoutRequest,
    user: TemaAiV2UserContext = Depends(get_current_tema_ai_v2_user),
):
    """Create checkout only for the guest owner of a stored FREE standard-period report."""
    if not _is_guest(user):
        raise HTTPException(status_code=403, detail="Checkout guest riservato agli utenti anonimi.")
    report = _get_owned_oroscopo_ai_v2_report(body.report_id, user)
    if report.get("tier") != "free":
        raise HTTPException(status_code=409, detail="Report non disponibile per checkout guest.")
    checkout_args = {"report": report, "owner_sub": user.sub}
    if body.attribution is not None:
        checkout_args["attribution"] = body.attribution
    return create_oroscopo_ai_v2_guest_checkout(**checkout_args)


@router.post("/oroscopo-ai-v2/unlock")
def unlock_oroscopo_ai_v2(
    body: OroscopoAiV2UnlockRequest,
    user: TemaAiV2UserContext = Depends(get_current_tema_ai_v2_user),
):
    """Sblocca il Premium gia' persistito solo tramite la RPC atomica."""
    report = _get_owned_oroscopo_ai_v2_report(body.report_id, user)
    if _is_guest(user):
        raise HTTPException(status_code=402, detail="PAYMENT_REQUIRED")

    tier = report.get("tier")
    if tier == "premium":
        return {
            "report_id": report["id"],
            "tier": "premium",
            "full_report": _persisted_report_part_or_error(report, "full_report"),
            **_public_response_metadata(report),
        }
    if tier != "free":
        raise HTTPException(status_code=409, detail="Tier report non valido.")

    # Bootstrap lazy esistente: non consuma crediti e non salva lo stato.
    load_user_credits_state(user)
    try:
        rpc_result = unlock_oroscopo_ai_v2_with_credits(
            report_id=body.report_id,
            user_id=user.sub,
            user_role=user.role,
        )
    except Exception:
        logger.exception("[OROSCOPO_AI_V2] RPC unlock fallita report_id=%r", body.report_id)
        raise HTTPException(status_code=502, detail="Sblocco Premium non disponibile.")

    rpc_status = rpc_result.get("status")
    if rpc_status == "insufficient_credits":
        raise HTTPException(status_code=402, detail="INSUFFICIENT_CREDITS")
    if rpc_status == "not_owner":
        raise HTTPException(status_code=403, detail="Report non autorizzato.")
    if rpc_status == "not_found":
        raise HTTPException(status_code=404, detail="Report non trovato.")
    if rpc_status in {"invalid_tier", "invalid_report_type"}:
        raise HTTPException(status_code=409, detail="Report non sbloccabile.")
    if rpc_status not in {"unlocked", "already_premium"}:
        raise HTTPException(status_code=502, detail="Sblocco Premium non disponibile.")

    confirmed_report = _get_owned_oroscopo_ai_v2_report(body.report_id, user)
    if confirmed_report.get("tier") != "premium":
        raise HTTPException(status_code=502, detail="Sblocco Premium non confermato.")
    if rpc_status == "unlocked":
        _send_oroscopo_ai_v2_credits_unlock_notification(confirmed_report)
    return {
        "report_id": confirmed_report["id"],
        "tier": "premium",
        "full_report": _persisted_report_part_or_error(confirmed_report, "full_report"),
        **_public_response_metadata(confirmed_report),
    }
