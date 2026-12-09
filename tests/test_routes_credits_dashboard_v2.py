import asyncio
import base64
from datetime import datetime, timedelta, timezone
import importlib
import json
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException


ROOT = Path(__file__).resolve().parents[1]
AUTH_ROOT = ROOT.parent / "astrobot_auth"
for path in (str(ROOT), str(AUTH_ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)


class CreditsDashboardTemaV2HistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._old_environment = {
            key: os.environ.get(key)
            for key in (
                "SUPABASE_URL",
                "SUPABASE_SERVICE_ROLE_KEY",
                "AUTH_PUBLIC_KEY_PEM",
                "AUTH_PUBLIC_KEY_PATH",
                "AUTH_ISSUER",
                "AUTH_AUDIENCE",
            )
        }
        cls._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls._private_key_pem = cls._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cls._public_key_pem = cls._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        os.environ.update({
            "SUPABASE_URL": "https://supabase.test",
            "SUPABASE_SERVICE_ROLE_KEY": "test-service-role-key",
            "AUTH_PUBLIC_KEY_PEM": cls._public_key_pem.decode("utf-8"),
            "AUTH_ISSUER": "astrobot-auth-pub",
            "AUTH_AUDIENCE": "chatbot-test",
        })
        sys.modules.pop("routes_credits_dashboard", None)
        cls.dashboard = importlib.import_module("routes_credits_dashboard")

    @classmethod
    def tearDownClass(cls):
        sys.modules.pop("routes_credits_dashboard", None)
        for key, value in cls._old_environment.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _token(self, **overrides):
        now = datetime.now(timezone.utc)
        payload = {
            "sub": "user-own",
            "role": "free",
            "email": "same@example.test",
            "iss": "astrobot-auth-pub",
            "aud": "chatbot-test",
            "iat": now,
            "exp": now + timedelta(minutes=5),
        }
        payload.update(overrides)
        return jwt.encode(payload, self._private_key_pem, algorithm="RS256")

    def _assert_unauthorized(self, token):
        with self.assertRaises(HTTPException) as context:
            self.dashboard.get_current_user(authorization=f"Bearer {token}")
        self.assertEqual(401, context.exception.status_code)

    def _history_response(self, report_rows, owned_oroscopo_rows=None):
        captured = {"params": []}

        async def fake_supabase_get(path, params=None):
            if path.endswith("usage_logs"):
                return []
            if path.endswith("report_history"):
                captured["params"].append(params)
                if params.get("feature") == "eq.oroscopo_ai_v2":
                    return owned_oroscopo_rows or []
                return report_rows
            if path.endswith("purchases"):
                return []
            self.fail(f"Query inattesa: {path}")

        user = self.dashboard.UserContext(user_id="user-own", role="free", email="same@example.test")
        with patch.object(self.dashboard, "supabase_get", side_effect=fake_supabase_get):
            response = asyncio.run(self.dashboard.get_usage_history(user))
        return response, captured["params"]

    def test_history_excludes_other_and_null_v2_owner_with_same_email(self):
        rows = [
            {"id": "legacy-1", "feature": "tema_ai", "tier": "premium", "user_id": None},
            {"id": "v2-own", "feature": "tema_ai_v2", "tier": "premium", "user_id": "user-own"},
            {"id": "v2-other", "feature": "tema_ai_v2", "tier": "premium", "user_id": "user-other"},
            {"id": "v2-null", "feature": "tema_ai_v2", "tier": "premium", "user_id": None},
            {"id": "v2-free", "feature": "tema_ai_v2", "tier": "free", "user_id": "user-own"},
        ]

        response, _ = self._history_response(rows)

        self.assertEqual(["legacy-1", "v2-own"], [row["id"] for row in response.report_history])

    def test_query_filters_tema_v2_and_loads_owned_oroscopo_v2(self):
        _, queries = self._history_response([])
        params, owned_oroscopo_params = queries

        self.assertEqual("eq.premium", params["tier"])
        self.assertEqual(20, params["limit"])
        self.assertEqual(
            "(feature.neq.tema_ai_v2,feature.is.null,user_id.eq.user-own)",
            params["or"],
        )
        self.assertEqual("eq.oroscopo_ai_v2", owned_oroscopo_params["feature"])
        self.assertEqual("eq.premium", owned_oroscopo_params["tier"])
        self.assertEqual("eq.user-own", owned_oroscopo_params["user_id"])

    def test_history_includes_owned_oroscopo_v2_even_if_report_email_differs(self):
        rows = [{"id": "legacy-1", "feature": "tema_ai", "tier": "premium", "user_id": None}]
        owned = [{
            "id": "oroscopo-own",
            "feature": "oroscopo_ai_v2",
            "tier": "premium",
            "user_id": "user-own",
            "email": "other@example.test",
            "lang": "it",
            "report_type": "weekly",
            "created_at": "2026-11-20T10:00:00Z",
            "report_json": {"public_metadata": {"scope": "weekly", "period": {"start_date": "2026-11-16", "end_date": "2026-11-22", "subperiods": []}}},
        }]

        response, _ = self._history_response(rows, owned)

        self.assertEqual(["oroscopo-own", "legacy-1"], [row["id"] for row in response.report_history])
        saved = response.report_history[0]
        self.assertEqual({"public_metadata"}, set(saved["report_json"]))
        self.assertNotIn("email", saved)

    def test_history_includes_guest_oroscopo_v2_only_for_matching_verified_email(self):
        rows = [
            {"id": "oroscopo-guest-own", "feature": "oroscopo_ai_v2", "tier": "premium", "user_id": None, "email": " SAME@EXAMPLE.TEST ", "report_json": {}},
            {"id": "oroscopo-guest-other-email", "feature": "oroscopo_ai_v2", "tier": "premium", "user_id": None, "email": "other@example.test", "report_json": {}},
        ]

        response, _ = self._history_response(rows)

        self.assertEqual(["oroscopo-guest-own"], [row["id"] for row in response.report_history])

    def test_history_excludes_other_owner_and_free_oroscopo_v2_even_with_matching_email(self):
        rows = [
            {"id": "oroscopo-other", "feature": "oroscopo_ai_v2", "tier": "premium", "user_id": "user-other", "email": "same@example.test", "report_json": {}},
            {"id": "oroscopo-free", "feature": "oroscopo_ai_v2", "tier": "free", "user_id": None, "email": "same@example.test", "report_json": {}},
        ]

        response, _ = self._history_response(rows)

        self.assertEqual([], response.report_history)

    def test_oroscopo_v2_history_never_exposes_premium_or_generation_payload(self):
        rows = [{
            "id": "oroscopo-guest-own",
            "feature": "oroscopo_ai_v2",
            "tier": "premium",
            "user_id": None,
            "email": "same@example.test",
            "request_json": {"owner_sub": "anon-device"},
            "report_json": {
                "full_report": {"summary": "reserved"},
                "locked_report": {"teaser": "reserved"},
                "generation_metadata": {"input_tokens": 123},
                "public_metadata": {"scope": "daily", "period": {"start_date": "2026-11-20", "end_date": "2026-11-20", "subperiods": []}},
            },
        }]

        response, _ = self._history_response(rows)

        saved = response.report_history[0]
        self.assertEqual({"public_metadata"}, set(saved["report_json"]))
        self.assertNotIn("request_json", saved)
        self.assertNotIn("full_report", saved["report_json"])
        self.assertNotIn("locked_report", saved["report_json"])
        self.assertNotIn("generation_metadata", saved["report_json"])

    def test_valid_rs256_token_preserves_user_context(self):
        user = self.dashboard.get_current_user(authorization=f"Bearer {self._token()}")

        self.assertEqual("user-own", user.user_id)
        self.assertEqual("free", user.role)
        self.assertEqual("same@example.test", user.email)

    def test_altered_signature_is_rejected(self):
        token = self._token()
        header, payload, _ = token.split(".")
        self._assert_unauthorized(f"{header}.{payload}.invalid-signature")

    def test_expired_token_is_rejected(self):
        now = datetime.now(timezone.utc)
        self._assert_unauthorized(self._token(iat=now - timedelta(hours=2), exp=now - timedelta(hours=1)))

    def test_wrong_issuer_is_rejected(self):
        self._assert_unauthorized(self._token(iss="wrong-issuer"))

    def test_wrong_audience_is_rejected(self):
        self._assert_unauthorized(self._token(aud="wrong-audience"))

    def test_missing_required_sub_is_rejected(self):
        self._assert_unauthorized(self._token(sub=None))

    def test_token_not_yet_valid_is_rejected(self):
        self._assert_unauthorized(self._token(nbf=datetime.now(timezone.utc) + timedelta(minutes=5)))

    def test_unsigned_token_is_rejected(self):
        now = datetime.now(timezone.utc)
        token = jwt.encode(
            {
                "sub": "user-own",
                "iss": "astrobot-auth-pub",
                "aud": "chatbot-test",
                "iat": now,
                "exp": now + timedelta(minutes=5),
            },
            key="",
            algorithm="none",
        )
        self._assert_unauthorized(token)

    def test_sub_altered_without_resigning_is_rejected(self):
        token = self._token()
        header, payload, signature = token.split(".")
        decoded = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        decoded["sub"] = "user-victim"
        tampered_payload = base64.urlsafe_b64encode(
            json.dumps(decoded, separators=(",", ":")).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        self._assert_unauthorized(f"{header}.{tampered_payload}.{signature}")

    def test_missing_token_is_rejected(self):
        with self.assertRaises(HTTPException) as context:
            self.dashboard.get_current_user(authorization=None)
        self.assertEqual(401, context.exception.status_code)

    def test_unauthorized_algorithm_is_rejected(self):
        now = datetime.now(timezone.utc)
        token = jwt.encode(
            {
                "sub": "user-own",
                "iss": "astrobot-auth-pub",
                "aud": "chatbot-test",
                "iat": now,
                "exp": now + timedelta(minutes=5),
            },
            key="test-hmac-secret",
            algorithm="HS256",
        )
        self._assert_unauthorized(token)

    def test_credits_state_response_schema_is_unchanged_for_valid_user(self):
        state = SimpleNamespace(
            user_id="user-own",
            role="free",
            is_guest=False,
            paid_credits=3,
            free_credits_balance=1,
            cookies_accepted=False,
            marketing_consent=None,
            free_grant_amount=0,
            free_grant_interval_days=0,
        )
        user = self.dashboard.get_current_user(authorization=f"Bearer {self._token()}")

        async def fake_profile(_user_id):
            return "same@example.test", False

        with (
            patch.object(self.dashboard, "load_user_credits_state", return_value=state),
            patch.object(self.dashboard, "fetch_user_email_and_marketing", side_effect=fake_profile),
        ):
            response = asyncio.run(self.dashboard.get_credits_state(user))

        self.assertEqual("user-own", response.user_id)
        self.assertEqual("same@example.test", response.email)
        self.assertEqual(4, response.total_available)


if __name__ == "__main__":
    unittest.main()
