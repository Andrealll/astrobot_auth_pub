import asyncio
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import BackgroundTasks, HTTPException


ROOT = Path(__file__).resolve().parents[1]
AUTH_ROOT = ROOT.parent / "astrobot_auth"
for path in (str(ROOT), str(AUTH_ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)

import routes_tema_ai_v2_billing as v2
from auth.billing import routes_billing


def guest_report(*, tier="free", owner_sub="anon-device-1"):
    return {
        "id": "report-1",
        "email": "guest@example.test",
        "feature": "tema_ai_v2",
        "tier": tier,
        "user_id": None,
        "lang": "it",
        "request_json": {"owner_sub": owner_sub},
        "report_json": {
            "full_report": {"titolo": "Completo", "sezioni": []},
            "tema_vis": {
                "meta": {"data": "1984-07-19", "ora": "08:50", "ora_ignota": False, "citta": "Napoli"},
                "chart_png_base64": "iVBORw0KGgo=",
                "pianeti": [],
                "aspetti": [],
            },
        },
    }


def full_report_with_eight_sections():
    return {
        "titolo": "Tema Premium",
        "sezioni": [
            {"titolo": f"Sezione {index}", "apertura": f"Apertura {index}", "analisi": f"Analisi completa {index}"}
            for index in range(1, 9)
        ],
    }


def logged_report(*, tier="free", user_id="user-1"):
    report = guest_report(tier=tier)
    report["user_id"] = user_id
    report["request_json"] = {}
    return report


def oroscopo_guest_report(*, tier="free", report_type="weekly", owner_sub="anon-device-1"):
    return {
        "id": "oroscopo-report-1", "email": "guest@example.test", "feature": "oroscopo_ai_v2",
        "tier": tier, "report_type": report_type, "user_id": None, "lang": "it",
        "request_json": {"owner_sub": owner_sub},
        "report_json": {"full_report": {"intro": "Premium"}, "locked_report": {"teaser": {}}},
    }


class TemaAiV2BillingRouteTests(unittest.TestCase):
    def setUp(self):
        self.guest = v2.TemaAiV2UserContext(sub="anon-device-1", role="free")
        self.logged = v2.TemaAiV2UserContext(sub="user-1", role="free")

    @patch.object(v2, "create_tema_ai_v2_guest_checkout")
    @patch.object(v2, "get_report_history_by_id")
    def test_guest_checkout_uses_server_owned_report(self, get_report, checkout):
        get_report.return_value = guest_report()
        checkout.return_value = {"checkout_url": "https://stripe.test", "order_id": "order-1"}

        result = v2.create_tema_ai_v2_checkout(v2.TemaAiV2ReportRequest(report_id="report-1"), self.guest)

        self.assertEqual(result["order_id"], "order-1")
        checkout.assert_called_once_with(
            report=get_report.return_value,
            owner_sub="anon-device-1",
            attribution=None,
        )

    @patch.object(v2, "get_report_history_by_id")
    def test_guest_checkout_rejects_wrong_owner(self, get_report):
        get_report.return_value = guest_report(owner_sub="anon-other")
        with self.assertRaises(HTTPException) as caught:
            v2.create_tema_ai_v2_checkout(v2.TemaAiV2ReportRequest(report_id="report-1"), self.guest)
        self.assertEqual(caught.exception.status_code, 403)

    @patch.object(v2, "get_report_history_by_id")
    def test_recovery_returns_only_deterministic_locked_projection_for_free_report(self, get_report):
        report = guest_report()
        report["report_json"]["full_report"] = full_report_with_eight_sections()
        get_report.return_value = report

        result = v2.recover_tema_ai_v2_report("report-1", self.guest)

        self.assertEqual(result["tier"], "free")
        self.assertNotIn("full_report", result)
        self.assertEqual(len(result["locked_report"]["sezioni"]), 8)
        self.assertNotIn("analisi", result["locked_report"]["sezioni"][0])
        self.assertNotIn("pianeti", result["tema_vis_preview"])
        self.assertNotIn("aspetti", result["tema_vis_preview"])

    @patch.object(v2, "get_report_history_by_id")
    def test_recovery_returns_saved_premium_without_generation(self, get_report):
        report = guest_report(tier="premium")
        report["report_json"]["full_report"] = full_report_with_eight_sections()
        get_report.return_value = report

        result = v2.recover_tema_ai_v2_report("report-1", self.guest)

        self.assertEqual(result["tier"], "premium")
        self.assertEqual(result["full_report"], report["report_json"]["full_report"])

    @patch.object(v2, "get_report_history_by_id")
    def test_verified_email_can_recover_guest_report(self, get_report):
        report = guest_report()
        report["report_json"]["full_report"] = full_report_with_eight_sections()
        get_report.return_value = report
        verified_user = v2.TemaAiV2UserContext(sub="user-verified", role="free", email="guest@example.test")

        result = v2.recover_tema_ai_v2_report("report-1", verified_user)

        self.assertEqual(result["report_id"], "report-1")

    @patch.object(v2, "get_report_history_by_id")
    def test_wrong_verified_email_cannot_recover_guest_report(self, get_report):
        get_report.return_value = guest_report()
        wrong_user = v2.TemaAiV2UserContext(sub="user-other", role="free", email="other@example.test")

        with self.assertRaises(HTTPException) as caught:
            v2.recover_tema_ai_v2_report("report-1", wrong_user)
        self.assertEqual(caught.exception.status_code, 403)


class TemaAiV2JwtTests(unittest.TestCase):
    def setUp(self):
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.now = datetime.now(timezone.utc)
        self.guest = v2.TemaAiV2UserContext(sub="anon-device-1", role="free")
        self.logged = v2.TemaAiV2UserContext(sub="user-1", role="free")

    def _token(self, *, private_key=None, issuer=None, audience=None, expires_delta=timedelta(minutes=5)):
        payload = {
            "sub": "anon-device-1",
            "role": "free",
            "iss": issuer or v2.ISSUER,
            "aud": audience or v2.AUDIENCE,
            "iat": self.now,
            "exp": self.now + expires_delta,
        }
        return jwt.encode(payload, private_key or self.private_key, algorithm="RS256")

    def _verify(self, token):
        with patch.object(v2, "_load_v2_public_key", return_value=self.public_key):
            return v2.get_current_tema_ai_v2_user(f"Bearer {token}")

    def test_valid_rs256_token_is_accepted(self):
        user = self._verify(self._token())
        self.assertEqual(user.sub, "anon-device-1")

    def test_altered_signature_is_rejected(self):
        other_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(HTTPException) as caught:
            self._verify(self._token(private_key=other_private_key))
        self.assertEqual(caught.exception.status_code, 401)

    def test_expired_token_is_rejected(self):
        with self.assertRaises(HTTPException) as caught:
            self._verify(self._token(expires_delta=timedelta(minutes=-5)))
        self.assertEqual(caught.exception.status_code, 401)

    def test_wrong_issuer_is_rejected(self):
        with self.assertRaises(HTTPException) as caught:
            self._verify(self._token(issuer="wrong-issuer"))
        self.assertEqual(caught.exception.status_code, 401)

    def test_wrong_audience_is_rejected(self):
        with self.assertRaises(HTTPException) as caught:
            self._verify(self._token(audience="wrong-audience"))
        self.assertEqual(caught.exception.status_code, 401)

    def test_missing_token_is_rejected(self):
        with self.assertRaises(HTTPException) as caught:
            v2.get_current_tema_ai_v2_user(None)
        self.assertEqual(caught.exception.status_code, 401)

    @patch.object(v2, "create_tema_ai_v2_guest_checkout")
    @patch.object(v2, "get_report_history_by_id")
    def test_checkout_works_with_verified_token(self, get_report, checkout):
        get_report.return_value = guest_report()
        checkout.return_value = {"checkout_url": "https://stripe.test", "order_id": "order-1"}
        user = self._verify(self._token())

        result = v2.create_tema_ai_v2_checkout(v2.TemaAiV2ReportRequest(report_id="report-1"), user)

        self.assertEqual(result["order_id"], "order-1")

    @patch.object(v2, "get_report_history_by_id")
    def test_unlock_works_with_verified_token(self, get_report):
        get_report.return_value = guest_report(tier="premium")
        user = self._verify(self._token())

        result = v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), user)

        self.assertEqual(result["full_report"], get_report.return_value["report_json"]["full_report"])
        self.assertEqual(result["tema_vis"], get_report.return_value["report_json"]["tema_vis"])

    def test_logged_user_cannot_use_guest_checkout(self):
        with self.assertRaises(HTTPException) as caught:
            v2.create_tema_ai_v2_checkout(v2.TemaAiV2ReportRequest(report_id="report-1"), self.logged)
        self.assertEqual(caught.exception.status_code, 403)

    @patch.object(v2, "get_report_history_by_id")
    def test_guest_free_cannot_unlock_before_payment(self, get_report):
        get_report.return_value = guest_report()
        with self.assertRaises(HTTPException) as caught:
            v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.guest)
        self.assertEqual(caught.exception.status_code, 402)

    @patch.object(v2, "get_report_history_by_id")
    def test_guest_premium_unlock_returns_saved_full_report(self, get_report):
        get_report.return_value = guest_report(tier="premium")
        result = v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.guest)
        self.assertEqual(result["full_report"], get_report.return_value["report_json"]["full_report"])
        self.assertEqual(result["tema_vis"], get_report.return_value["report_json"]["tema_vis"])

    @patch.object(v2, "update_report_history_tier")
    @patch.object(v2, "_send_tema_ai_v2_premium_report_email")
    @patch.object(v2, "_send_tema_ai_v2_credits_unlock_confirmation_email")
    @patch.object(v2, "save_user_credits_state")
    @patch.object(v2, "apply_premium_consumption")
    @patch.object(v2, "decide_premium_mode")
    @patch.object(v2, "load_user_credits_state")
    @patch.object(v2, "get_report_history_by_id")
    def test_logged_free_with_credits_consumes_once_and_unlocks(self, get_report, load, decide, apply, save, confirm, premium_email, update):
        get_report.return_value = logged_report()
        get_report.return_value["report_json"]["full_report"] = full_report_with_eight_sections()
        state, decision = Mock(), Mock()
        load.return_value, decide.return_value = state, decision

        result = v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.logged)

        self.assertIn("full_report", result)
        self.assertEqual(result["tema_vis"], get_report.return_value["report_json"]["tema_vis"])
        apply.assert_called_once_with(state, decision, feature_cost=4)
        save.assert_called_once_with(state)
        update.assert_called_once_with("report-1", "premium")
        confirm.assert_called_once_with("guest@example.test", "it")
        premium_email.assert_called_once_with("guest@example.test", "it", full_report_with_eight_sections())

    @patch.object(v2, "decide_premium_mode")
    @patch.object(v2, "load_user_credits_state")
    @patch.object(v2, "get_report_history_by_id")
    def test_logged_free_without_credits_returns_402(self, get_report, load, decide):
        get_report.return_value = logged_report()
        load.return_value = Mock()
        decide.side_effect = HTTPException(status_code=402, detail="INSUFFICIENT_CREDITS")
        with self.assertRaises(HTTPException) as caught:
            v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.logged)
        self.assertEqual(caught.exception.status_code, 402)

    @patch.object(v2, "_send_tema_ai_v2_premium_report_email")
    @patch.object(v2, "_send_tema_ai_v2_credits_unlock_confirmation_email")
    @patch.object(v2, "load_user_credits_state")
    @patch.object(v2, "get_report_history_by_id")
    def test_logged_premium_unlock_does_not_consume_or_send_duplicate_email(self, get_report, load, confirm, premium_email):
        get_report.return_value = logged_report(tier="premium")
        result = v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.logged)
        self.assertIn("full_report", result)
        self.assertEqual(result["tema_vis"], get_report.return_value["report_json"]["tema_vis"])
        load.assert_not_called()
        confirm.assert_not_called()
        premium_email.assert_not_called()

    @patch.object(v2, "update_report_history_tier")
    @patch.object(v2, "_send_tema_ai_v2_premium_report_email")
    @patch.object(v2, "_send_tema_ai_v2_credits_unlock_confirmation_email", side_effect=RuntimeError("resend down"))
    @patch.object(v2, "save_user_credits_state")
    @patch.object(v2, "apply_premium_consumption")
    @patch.object(v2, "decide_premium_mode")
    @patch.object(v2, "load_user_credits_state")
    @patch.object(v2, "get_report_history_by_id")
    def test_logged_resend_failure_does_not_undo_unlock(self, get_report, load, decide, apply, save, confirm, premium_email, update):
        get_report.return_value = logged_report()
        state, decision = Mock(), Mock()
        load.return_value, decide.return_value = state, decision

        result = v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.logged)

        self.assertIn("full_report", result)
        apply.assert_called_once_with(state, decision, feature_cost=4)
        save.assert_called_once_with(state)
        update.assert_called_once_with("report-1", "premium")
        premium_email.assert_called_once()

    @patch.object(v2, "get_report_history_by_id")
    def test_report_without_chart_data_unlocks_full_report(self, get_report):
        report = guest_report(tier="premium")
        report["report_json"].pop("tema_vis")
        get_report.return_value = report

        result = v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.guest)

        self.assertEqual(report["report_json"]["full_report"], result["full_report"])
        self.assertIsNone(result["tema_vis"])

    @patch.object(v2, "create_tema_ai_v2_chart_signed_url", return_value="https://storage.test/signed-chart")
    @patch.object(v2, "get_report_history_by_id")
    def test_storage_chart_is_signed_only_after_owned_report_check(self, get_report, sign_chart):
        report = guest_report(tier="premium")
        report["report_json"]["tema_vis"].pop("chart_png_base64")
        report["report_json"]["tema_vis"]["chart_storage"] = {
            "bucket": "tema-ai-v2-charts",
            "path": "charts/chart.png",
        }
        get_report.return_value = report

        result = v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.guest)

        self.assertEqual("https://storage.test/signed-chart", result["tema_vis"]["chart_url"])
        self.assertNotIn("chart_storage", result["tema_vis"])
        sign_chart.assert_called_once_with({"bucket": "tema-ai-v2-charts", "path": "charts/chart.png"})

    @patch.object(v2, "create_tema_ai_v2_chart_signed_url", side_effect=RuntimeError("not found"))
    @patch.object(v2, "get_report_history_by_id")
    def test_missing_or_expired_storage_chart_does_not_block_unlock(self, get_report, sign_chart):
        report = guest_report(tier="premium")
        report["report_json"]["tema_vis"].pop("chart_png_base64")
        report["report_json"]["tema_vis"]["chart_storage"] = {
            "bucket": "tema-ai-v2-charts",
            "path": "charts/missing.png",
        }
        get_report.return_value = report

        result = v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.guest)

        self.assertIn("full_report", result)
        self.assertNotIn("chart_url", result["tema_vis"])

    @patch.object(v2, "get_report_history_by_id")
    def test_logged_wrong_owner_cannot_unlock(self, get_report):
        get_report.return_value = logged_report(user_id="user-other")
        with self.assertRaises(HTTPException) as caught:
            v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.logged)
        self.assertEqual(caught.exception.status_code, 403)

    @patch.object(v2, "get_report_history_by_id")
    def test_guest_wrong_owner_cannot_unlock(self, get_report):
        get_report.return_value = guest_report(tier="premium", owner_sub="anon-other")
        with self.assertRaises(HTTPException) as caught:
            v2.unlock_tema_ai_v2(v2.TemaAiV2ReportRequest(report_id="report-1"), self.guest)
        self.assertEqual(caught.exception.status_code, 403)


class TemaAiV2WebhookTests(unittest.TestCase):
    @patch.object(routes_billing, "update_report_history_tier")
    @patch.object(routes_billing, "get_report_history_by_id")
    @patch.object(routes_billing, "get_supabase")
    @patch.object(routes_billing, "generate_guest_order")
    def test_paid_order_promotes_same_report_without_generation(self, generate, get_client, get_report, update):
        client = Mock()
        client.table.return_value.select.return_value.eq.return_value.maybe_single.return_value.execute.return_value.data = {
            "stripe_session_id": "cs-1",
            "payload": {"report_id": "report-1", "owner_sub": "anon-device-1", "feature": "tema_ai_v2"},
        }
        get_client.return_value = client
        get_report.return_value = guest_report()

        result = routes_billing._promote_tema_ai_v2_guest_order(
            order_id="order-1", report_id="report-1", stripe_session_id="cs-1", event_id="evt-1"
        )

        self.assertEqual(result, "promoted")
        update.assert_called_once_with("report-1", "premium")
        generate.assert_not_called()

    @patch.object(routes_billing, "update_report_history_tier")
    @patch.object(routes_billing, "get_report_history_by_id")
    @patch.object(routes_billing, "get_supabase")
    def test_duplicate_paid_order_is_idempotent(self, get_client, get_report, update):
        client = Mock()
        client.table.return_value.select.return_value.eq.return_value.maybe_single.return_value.execute.return_value.data = {
            "stripe_session_id": "cs-1",
            "payload": {"report_id": "report-1", "owner_sub": "anon-device-1", "feature": "tema_ai_v2"},
        }
        get_client.return_value = client
        get_report.return_value = guest_report(tier="premium")

        result = routes_billing._promote_tema_ai_v2_guest_order(
            order_id="order-1", report_id="report-1", stripe_session_id="cs-1", event_id="evt-1"
        )

        self.assertEqual(result, "already_premium")
        update.assert_not_called()

    @patch.object(routes_billing, "_send_tema_ai_v2_premium_report_email")
    @patch.object(routes_billing, "_send_tema_ai_v2_payment_confirmation_email")
    @patch.object(routes_billing, "get_report_history_by_id")
    def test_guest_promoted_sends_payment_and_complete_premium_email(self, get_report, confirmation, premium_email):
        report = guest_report(tier="premium")
        report["report_json"]["full_report"] = full_report_with_eight_sections()
        get_report.return_value = report

        routes_billing._send_tema_ai_v2_guest_notifications_if_promoted("promoted", "report-1")

        confirmation.assert_called_once_with("guest@example.test", "it")
        premium_email.assert_called_once_with("guest@example.test", "it", full_report_with_eight_sections())

    @patch.object(routes_billing, "_send_tema_ai_v2_premium_report_email")
    @patch.object(routes_billing, "_send_tema_ai_v2_payment_confirmation_email")
    @patch.object(routes_billing, "get_report_history_by_id")
    def test_guest_retry_or_failed_promotion_sends_no_duplicate_email(self, get_report, confirmation, premium_email):
        routes_billing._send_tema_ai_v2_guest_notifications_if_promoted("already_premium", "report-1")
        routes_billing._send_tema_ai_v2_guest_notifications_if_promoted("failed", "report-1")

        get_report.assert_not_called()
        confirmation.assert_not_called()
        premium_email.assert_not_called()

    @patch.object(routes_billing, "_send_tema_ai_v2_premium_report_email")
    @patch.object(routes_billing, "_send_tema_ai_v2_payment_confirmation_email", side_effect=RuntimeError("resend down"))
    @patch.object(routes_billing, "get_report_history_by_id")
    def test_guest_resend_confirmation_failure_does_not_skip_premium_email(self, get_report, confirmation, premium_email):
        report = guest_report(tier="premium")
        report["report_json"]["full_report"] = full_report_with_eight_sections()
        get_report.return_value = report

        routes_billing._send_tema_ai_v2_guest_notifications_if_promoted("promoted", "report-1")

        confirmation.assert_called_once()
        premium_email.assert_called_once()


class OroscopoAiV2GuestCheckoutTests(unittest.TestCase):
    @patch.object(routes_billing, "stripe")
    @patch.object(routes_billing, "get_supabase")
    @patch.object(routes_billing, "_free_report_to_checkout_pack", return_value=("chat", "oroscopo", "oroscopo_settimanale"))
    @patch.object(routes_billing, "PAYMENT_PACKS", {"oroscopo_settimanale": {"stripe_price_id": "price_test"}})
    @patch.object(routes_billing, "STRIPE_SECRET_KEY", "sk_test")
    @patch.dict("os.environ", {"FRONTEND_BASE_URL": "https://web.test"}, clear=False)
    def test_standard_checkout_reuses_saved_report_without_generation(self, pack, get_client, stripe):
        client, session = Mock(), Mock(id="cs-1", url="https://stripe.test")
        client.table.return_value.insert.return_value.execute.return_value.data = [{"id": "order-1"}]
        get_client.return_value = client
        stripe.checkout.Session.create.return_value = session

        result = routes_billing.create_oroscopo_ai_v2_guest_checkout(
            report=oroscopo_guest_report(), owner_sub="anon-device-1"
        )

        self.assertEqual(result, {"checkout_url": "https://stripe.test", "order_id": "order-1"})
        self.assertEqual(stripe.checkout.Session.create.call_args.kwargs["metadata"]["flow"], "oroscopo_ai_v2_guest_order")
        self.assertEqual(stripe.checkout.Session.create.call_args.kwargs["metadata"]["report_id"], "oroscopo-report-1")

    @patch.object(routes_billing, "stripe")
    @patch.object(routes_billing, "get_supabase")
    def test_custom_is_rejected_before_order_or_stripe(self, get_client, stripe):
        with self.assertRaises(HTTPException) as caught:
            routes_billing.create_oroscopo_ai_v2_guest_checkout(
                report=oroscopo_guest_report(report_type="custom"), owner_sub="anon-device-1"
            )
        self.assertEqual(caught.exception.status_code, 409)
        get_client.assert_not_called()
        stripe.checkout.Session.create.assert_not_called()

    @patch.object(routes_billing, "update_report_history_tier")
    @patch.object(routes_billing, "get_report_history_by_id")
    @patch.object(routes_billing, "get_supabase")
    def test_paid_guest_order_promotes_same_oroscopo_report_without_generation(self, get_client, get_report, update):
        client = Mock()
        client.table.return_value.select.return_value.eq.return_value.maybe_single.return_value.execute.return_value.data = {
            "stripe_session_id": "cs-1", "payload": {"report_id": "oroscopo-report-1", "owner_sub": "anon-device-1", "feature": "oroscopo_ai_v2"},
        }
        get_client.return_value = client
        get_report.return_value = oroscopo_guest_report()

        result = routes_billing._promote_oroscopo_ai_v2_guest_order(
            order_id="order-1", report_id="oroscopo-report-1", stripe_session_id="cs-1", event_id="evt-1"
        )

        self.assertEqual(result, "promoted")
        update.assert_called_once_with("oroscopo-report-1", "premium")

    @patch.object(routes_billing, "update_report_history_tier")
    @patch.object(routes_billing, "get_report_history_by_id")
    @patch.object(routes_billing, "get_supabase")
    def test_duplicate_paid_webhook_is_idempotent_after_premium_promotion(self, get_client, get_report, update):
        client = Mock()
        client.table.return_value.select.return_value.eq.return_value.maybe_single.return_value.execute.return_value.data = {
            "stripe_session_id": "cs-1", "payload": {"report_id": "oroscopo-report-1", "owner_sub": "anon-device-1", "feature": "oroscopo_ai_v2"},
        }
        get_client.return_value = client
        get_report.return_value = oroscopo_guest_report(tier="premium")

        result = routes_billing._promote_oroscopo_ai_v2_guest_order(
            order_id="order-1", report_id="oroscopo-report-1", stripe_session_id="cs-1", event_id="evt-duplicate"
        )

        self.assertEqual(result, "already_premium")
        update.assert_not_called()

    @patch.object(routes_billing, "_promote_oroscopo_ai_v2_guest_order", return_value="promoted")
    @patch.object(routes_billing, "_purchase_already_processed", return_value=False)
    @patch.object(routes_billing, "STRIPE_WEBHOOK_SECRET", "whsec_test")
    @patch.object(routes_billing, "stripe")
    def test_paid_webhook_promotes_existing_oroscopo_report(self, stripe, _processed, promote):
        event = {"id": "evt-1", "type": "checkout.session.completed", "data": {"object": {"id": "cs-1", "payment_status": "paid"}}}
        stripe.Webhook.construct_event.return_value = event
        stripe.checkout.Session.retrieve.return_value = {"metadata": {"flow": "oroscopo_ai_v2_guest_order", "order_id": "order-1", "report_id": "oroscopo-report-1"}}
        request = Mock(headers={"stripe-signature": "sig"})
        request.body = Mock(return_value=asyncio.sleep(0, result=b"{}"))

        result = asyncio.run(routes_billing.stripe_webhook(request, BackgroundTasks()))

        self.assertEqual(result["status"], "oroscopo_ai_v2_promoted")
        promote.assert_called_once_with(order_id="order-1", report_id="oroscopo-report-1", stripe_session_id="cs-1", event_id="evt-1")

    @patch.object(routes_billing, "_promote_oroscopo_ai_v2_guest_order")
    @patch.object(routes_billing, "_purchase_already_processed", return_value=True)
    @patch.object(routes_billing, "STRIPE_WEBHOOK_SECRET", "whsec_test")
    @patch.object(routes_billing, "stripe")
    def test_duplicate_webhook_does_not_promote_twice(self, stripe, _processed, promote):
        event = {"id": "evt-duplicate", "type": "checkout.session.completed", "data": {"object": {"id": "cs-1", "payment_status": "paid"}}}
        stripe.Webhook.construct_event.return_value = event
        request = Mock(headers={"stripe-signature": "sig"})
        request.body = Mock(return_value=asyncio.sleep(0, result=b"{}"))

        result = asyncio.run(routes_billing.stripe_webhook(request, BackgroundTasks()))

        self.assertEqual(result["status"], "already_processed")
        promote.assert_not_called()


if __name__ == "__main__":
    unittest.main()
