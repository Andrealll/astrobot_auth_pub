import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi import HTTPException
from pydantic import ValidationError


ROOT = Path(__file__).resolve().parents[1]
AUTH_ROOT = ROOT.parent / "astrobot_auth"
for path in (str(ROOT), str(AUTH_ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)

import routes_oroscopo_ai_v2_recovery as recovery
from routes_tema_ai_v2_billing import TemaAiV2UserContext


def report(*, tier="free", owner_sub="anon-device-1", user_id=None, feature="oroscopo_ai_v2", public_metadata=None, report_type="weekly"):
    saved = {
        "id": "report-1",
        "email": "guest@example.test",
        "feature": feature,
        "tier": tier,
        "report_type": report_type,
        "user_id": user_id,
        "request_json": {"owner_sub": owner_sub} if user_id is None else {},
        "report_json": {
            "full_report": {"introduzione": "Analisi Premium riservata"},
            "locked_report": {"cosa_sta_emergendo": "Un segnale da approfondire"},
            "generation_metadata": {"cost_usd": 0.01},
        },
    }
    if public_metadata is not None:
        saved["report_json"]["public_metadata"] = public_metadata
    return saved


def public_metadata():
    return {
        "scope": "weekly",
        "period": {
            "start_date": "2027-03-08",
            "end_date": "2027-03-14",
            "subperiods": [{"code": "week_1", "label": "Settimana 1", "date_range": {"start": "2027-03-08", "end": "2027-03-14"}}],
        },
    }


class OroscopoAiV2RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.guest = TemaAiV2UserContext(sub="anon-device-1", role="free")
        self.logged = TemaAiV2UserContext(sub="user-1", role="free")

    @patch.object(recovery, "get_report_history_by_id")
    def test_guest_owner_is_authorized(self, get_report):
        saved_report = report()
        get_report.return_value = saved_report

        result = recovery._get_owned_oroscopo_ai_v2_report("report-1", self.guest)

        self.assertIs(result, saved_report)

    @patch.object(recovery, "get_report_history_by_id")
    def test_guest_owner_can_recover_free_locked_report_only(self, get_report):
        saved_report = report()
        get_report.return_value = saved_report

        result = recovery.recover_oroscopo_ai_v2_report("report-1", self.guest)

        self.assertEqual(result, {
            "report_id": "report-1",
            "tier": "free",
            "locked_report": saved_report["report_json"]["locked_report"],
        })
        self.assertNotIn("full_report", result)
        self.assertNotIn("generation_metadata", result)

    @patch.object(recovery, "get_report_history_by_id")
    def test_guest_non_owner_is_denied(self, get_report):
        get_report.return_value = report(owner_sub="anon-other")

        with self.assertRaises(HTTPException) as caught:
            recovery.recover_oroscopo_ai_v2_report("report-1", self.guest)

        self.assertEqual(caught.exception.status_code, 403)

    @patch.object(recovery, "get_report_history_by_id")
    def test_logged_owner_can_recover_free_locked_report_only(self, get_report):
        saved_report = report(user_id="user-1")
        get_report.return_value = saved_report

        result = recovery.recover_oroscopo_ai_v2_report("report-1", self.logged)

        self.assertEqual(result["locked_report"], saved_report["report_json"]["locked_report"])
        self.assertNotIn("full_report", result)

    @patch.object(recovery, "get_report_history_by_id")
    def test_logged_non_owner_is_denied(self, get_report):
        get_report.return_value = report(user_id="user-other")

        with self.assertRaises(HTTPException) as caught:
            recovery.recover_oroscopo_ai_v2_report("report-1", self.logged)

        self.assertEqual(caught.exception.status_code, 403)

    @patch.object(recovery, "get_report_history_by_id")
    def test_premium_returns_only_persisted_full_report(self, get_report):
        saved_report = report(tier="premium")
        get_report.return_value = saved_report

        result = recovery.recover_oroscopo_ai_v2_report("report-1", self.guest)

        self.assertEqual(result, {
            "report_id": "report-1",
            "tier": "premium",
            "full_report": saved_report["report_json"]["full_report"],
        })
        self.assertNotIn("locked_report", result)
        self.assertNotIn("generation_metadata", result)

    @patch.object(recovery, "get_report_history_by_id")
    def test_recovery_exposes_only_whitelisted_public_metadata_for_free_and_premium(self, get_report):
        saved_free = report(public_metadata=public_metadata())
        saved_premium = report(tier="premium", public_metadata=public_metadata())
        get_report.side_effect = [saved_free, saved_premium]

        free = recovery.recover_oroscopo_ai_v2_report("report-1", self.guest)
        premium = recovery.recover_oroscopo_ai_v2_report("report-1", self.guest)

        for result in (free, premium):
            self.assertEqual(result["scope"], "weekly")
            self.assertEqual(result["period"], public_metadata()["period"])
            self.assertNotIn("generation_metadata", result)
        self.assertNotIn("full_report", free)
        self.assertNotIn("locked_report", premium)

    @patch.object(recovery, "get_report_history_by_id")
    def test_legacy_report_without_public_metadata_keeps_existing_response_contract(self, get_report):
        get_report.return_value = report()

        result = recovery.recover_oroscopo_ai_v2_report("report-1", self.guest)

        self.assertNotIn("scope", result)
        self.assertNotIn("period", result)

    @patch.object(recovery, "create_oroscopo_ai_v2_guest_checkout")
    @patch.object(recovery, "get_report_history_by_id")
    def test_guest_checkout_uses_only_owned_free_report(self, get_report, checkout):
        saved = report()
        get_report.return_value = saved
        checkout.return_value = {"checkout_url": "https://stripe.test", "order_id": "order-1"}

        result = recovery.create_oroscopo_ai_v2_checkout(
            recovery.OroscopoAiV2GuestCheckoutRequest(report_id="report-1"), self.guest
        )

        self.assertEqual(result["order_id"], "order-1")
        checkout.assert_called_once_with(report=saved, owner_sub="anon-device-1")

    @patch.object(recovery, "create_oroscopo_ai_v2_guest_checkout")
    @patch.object(recovery, "get_report_history_by_id")
    def test_guest_checkout_forwards_optional_attribution_after_ownership_check(self, get_report, checkout):
        saved = report()
        get_report.return_value = saved
        checkout.return_value = {"checkout_url": "https://stripe.test", "order_id": "order-1"}
        attribution = {"attribution_context_id": "context-1", "consent_status": "accepted"}

        recovery.create_oroscopo_ai_v2_checkout(
            recovery.OroscopoAiV2GuestCheckoutRequest(report_id="report-1", attribution=attribution), self.guest
        )

        checkout.assert_called_once_with(report=saved, owner_sub="anon-device-1", attribution=attribution)

    @patch.object(recovery, "create_oroscopo_ai_v2_guest_checkout")
    @patch.object(recovery, "get_report_history_by_id")
    def test_guest_checkout_rejects_non_owner_before_checkout(self, get_report, checkout):
        get_report.return_value = report(owner_sub="anon-other")

        with self.assertRaises(HTTPException) as caught:
            recovery.create_oroscopo_ai_v2_checkout(
                recovery.OroscopoAiV2GuestCheckoutRequest(report_id="report-1"), self.guest
            )
        self.assertEqual(caught.exception.status_code, 403)
        checkout.assert_not_called()

    @patch.object(recovery, "create_oroscopo_ai_v2_guest_checkout")
    @patch.object(recovery, "get_report_history_by_id")
    def test_guest_checkout_rejects_paid_report_before_checkout(self, get_report, checkout):
        get_report.return_value = report(tier="premium")

        with self.assertRaises(HTTPException) as caught:
            recovery.create_oroscopo_ai_v2_checkout(
                recovery.OroscopoAiV2GuestCheckoutRequest(report_id="report-1"), self.guest
            )

        self.assertEqual(caught.exception.status_code, 409)
        checkout.assert_not_called()

    @patch.object(recovery, "get_report_history_by_id")
    def test_wrong_feature_is_denied(self, get_report):
        get_report.return_value = report(feature="tema_ai_v2")

        with self.assertRaises(HTTPException) as caught:
            recovery.recover_oroscopo_ai_v2_report("report-1", self.guest)

        self.assertEqual(caught.exception.status_code, 404)

    @patch.object(recovery, "get_report_history_by_id")
    def test_free_without_locked_report_never_falls_back_to_full_report(self, get_report):
        saved_report = report()
        del saved_report["report_json"]["locked_report"]
        get_report.return_value = saved_report

        with self.assertRaises(HTTPException) as caught:
            recovery.recover_oroscopo_ai_v2_report("report-1", self.guest)

        self.assertEqual(caught.exception.status_code, 500)
        self.assertEqual(saved_report["report_json"]["full_report"], {"introduzione": "Analisi Premium riservata"})


class OroscopoAiV2UnlockTests(unittest.TestCase):
    def setUp(self):
        self.guest = TemaAiV2UserContext(sub="anon-device-1", role="free")
        self.logged = TemaAiV2UserContext(sub="user-1", role="free")
        self.body = recovery.OroscopoAiV2UnlockRequest(report_id="report-1")

    @patch.object(recovery, "get_report_history_by_id")
    def test_logged_owner_can_begin_unlock(self, get_report):
        get_report.return_value = report(user_id="user-1")

        owned = recovery._get_owned_oroscopo_ai_v2_report("report-1", self.logged)

        self.assertEqual(owned["id"], "report-1")

    @patch.object(recovery, "get_report_history_by_id")
    def test_logged_non_owner_is_denied_before_wallet_or_rpc(self, get_report):
        get_report.return_value = report(user_id="user-other")
        with patch.object(recovery, "load_user_credits_state") as load_wallet, \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits") as unlock_rpc:
            with self.assertRaises(HTTPException) as caught:
                recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        self.assertEqual(caught.exception.status_code, 403)
        load_wallet.assert_not_called()
        unlock_rpc.assert_not_called()

    @patch.object(recovery, "get_report_history_by_id")
    def test_guest_is_rejected_before_wallet_or_rpc(self, get_report):
        get_report.return_value = report()
        with patch.object(recovery, "load_user_credits_state") as load_wallet, \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits") as unlock_rpc:
            with self.assertRaises(HTTPException) as caught:
                recovery.unlock_oroscopo_ai_v2(self.body, self.guest)

        self.assertEqual(caught.exception.status_code, 402)
        self.assertEqual(caught.exception.detail, "PAYMENT_REQUIRED")
        load_wallet.assert_not_called()
        unlock_rpc.assert_not_called()

    @patch.object(recovery, "get_report_history_by_id")
    def test_insufficient_credits_returns_controlled_error_without_premium(self, get_report):
        get_report.return_value = report(user_id="user-1")
        with patch.object(recovery, "load_user_credits_state") as load_wallet, \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits", return_value={"status": "insufficient_credits"}) as unlock_rpc:
            with self.assertRaises(HTTPException) as caught:
                recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        self.assertEqual(caught.exception.status_code, 402)
        self.assertEqual(caught.exception.detail, "INSUFFICIENT_CREDITS")
        load_wallet.assert_called_once_with(self.logged)
        unlock_rpc.assert_called_once_with(report_id="report-1", user_id="user-1", user_role="free")

    @patch.object(recovery, "get_report_history_by_id")
    def test_missing_wallet_is_initialized_lazily_before_rpc(self, get_report):
        saved = report(user_id="user-1")
        promoted = report(tier="premium", user_id="user-1")
        get_report.side_effect = [saved, promoted]
        with patch.object(recovery, "load_user_credits_state", return_value=Mock()) as load_wallet, \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits", return_value={"status": "unlocked"}):
            result = recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        load_wallet.assert_called_once_with(self.logged)
        self.assertEqual(result["full_report"], promoted["report_json"]["full_report"])

    @patch.object(recovery, "get_report_history_by_id")
    def test_success_returns_same_persisted_premium_after_confirmation(self, get_report):
        saved = report(user_id="user-1")
        promoted = report(tier="premium", user_id="user-1")
        promoted["report_json"]["full_report"] = {"introduzione": "Premium gia' salvato"}
        get_report.side_effect = [saved, promoted]
        with patch.object(recovery, "load_user_credits_state"), \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits", return_value={"status": "unlocked"}) as unlock_rpc:
            result = recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        self.assertEqual(result, {
            "report_id": "report-1",
            "tier": "premium",
            "full_report": promoted["report_json"]["full_report"],
        })
        unlock_rpc.assert_called_once_with(report_id="report-1", user_id="user-1", user_role="free")

    @patch.object(recovery, "_send_oroscopo_ai_v2_premium_report_email")
    @patch.object(recovery, "get_report_history_by_id")
    def test_successful_credits_unlock_sends_one_best_effort_premium_email(self, get_report, send_email):
        saved = report(user_id="user-1")
        promoted = report(tier="premium", user_id="user-1")
        get_report.side_effect = [saved, promoted]
        with patch.object(recovery, "load_user_credits_state"), \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits", return_value={"status": "unlocked"}):
            recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        send_email.assert_called_once_with("guest@example.test", "it", "report-1", promoted)

    @patch.object(recovery, "_send_oroscopo_ai_v2_premium_report_email")
    @patch.object(recovery, "get_report_history_by_id")
    def test_idempotent_credits_unlock_does_not_send_a_second_email(self, get_report, send_email):
        saved = report(user_id="user-1")
        promoted = report(tier="premium", user_id="user-1")
        get_report.side_effect = [saved, promoted]
        with patch.object(recovery, "load_user_credits_state"), \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits", return_value={"status": "already_premium"}):
            recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        send_email.assert_not_called()

    @patch.object(recovery, "_send_oroscopo_ai_v2_premium_report_email", side_effect=RuntimeError("resend unavailable"))
    @patch.object(recovery, "get_report_history_by_id")
    def test_credits_unlock_email_failure_does_not_hide_confirmed_premium(self, get_report, _send_email):
        saved = report(user_id="user-1")
        promoted = report(tier="premium", user_id="user-1")
        get_report.side_effect = [saved, promoted]
        with patch.object(recovery, "load_user_credits_state"), \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits", return_value={"status": "unlocked"}):
            result = recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        self.assertEqual(result["tier"], "premium")
        self.assertEqual(result["full_report"], promoted["report_json"]["full_report"])

    @patch.object(recovery, "get_report_history_by_id")
    def test_already_premium_returns_persisted_report_without_wallet_or_rpc(self, get_report):
        saved = report(tier="premium", user_id="user-1")
        get_report.return_value = saved
        with patch.object(recovery, "load_user_credits_state") as load_wallet, \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits") as unlock_rpc:
            result = recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        self.assertEqual(result["full_report"], saved["report_json"]["full_report"])
        load_wallet.assert_not_called()
        unlock_rpc.assert_not_called()

    @patch.object(recovery, "get_report_history_by_id")
    def test_rpc_already_premium_is_idempotent_after_concurrent_unlock(self, get_report):
        saved = report(user_id="user-1")
        promoted = report(tier="premium", user_id="user-1")
        get_report.side_effect = [saved, promoted]
        with patch.object(recovery, "load_user_credits_state") as load_wallet, \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits", return_value={"status": "already_premium"}) as unlock_rpc:
            result = recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        self.assertEqual(result["full_report"], promoted["report_json"]["full_report"])
        load_wallet.assert_called_once_with(self.logged)
        unlock_rpc.assert_called_once_with(report_id="report-1", user_id="user-1", user_role="free")

    @patch.object(recovery, "get_report_history_by_id")
    def test_rpc_error_never_returns_premium(self, get_report):
        get_report.return_value = report(user_id="user-1")
        with patch.object(recovery, "load_user_credits_state"), \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits", side_effect=RuntimeError("rpc down")):
            with self.assertRaises(HTTPException) as caught:
                recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        self.assertEqual(caught.exception.status_code, 502)

    @patch.object(recovery, "get_report_history_by_id")
    def test_unconfirmed_promotion_never_returns_premium(self, get_report):
        saved = report(user_id="user-1")
        get_report.side_effect = [saved, saved]
        with patch.object(recovery, "load_user_credits_state"), \
             patch.object(recovery, "unlock_oroscopo_ai_v2_with_credits", return_value={"status": "unlocked"}):
            with self.assertRaises(HTTPException) as caught:
                recovery.unlock_oroscopo_ai_v2(self.body, self.logged)

        self.assertEqual(caught.exception.status_code, 502)

    def test_request_forbids_client_user_id_or_credit_cost(self):
        with self.assertRaises(ValidationError):
            recovery.OroscopoAiV2UnlockRequest(
                report_id="report-1", user_id="user-other", feature_cost=999
            )
