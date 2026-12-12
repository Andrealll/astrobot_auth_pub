import asyncio
from datetime import datetime, timedelta, timezone
import importlib
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class _FakeResponse:
    status_code = 200
    text = ""


class _FakeAsyncClient:
    calls = []

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False

    async def put(self, url, **kwargs):
        self.calls.append(("put", url, kwargs))
        return _FakeResponse()

    async def post(self, url, **kwargs):
        self.calls.append(("post", url, kwargs))
        return _FakeResponse()

    async def patch(self, url, **kwargs):
        self.calls.append(("patch", url, kwargs))
        return _FakeResponse()


class RoutesUserJwtTests(unittest.TestCase):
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
        public_key_pem = cls._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        os.environ.update(
            {
                "SUPABASE_URL": "https://supabase.test",
                "SUPABASE_SERVICE_ROLE_KEY": "test-service-role-key",
                "AUTH_PUBLIC_KEY_PEM": public_key_pem.decode("utf-8"),
                "AUTH_ISSUER": "astrobot-auth-pub",
                "AUTH_AUDIENCE": "chatbot-test",
            }
        )
        sys.modules.pop("routes_user", None)
        cls.routes_user = importlib.import_module("routes_user")

    @classmethod
    def tearDownClass(cls):
        sys.modules.pop("routes_user", None)
        for key, value in cls._old_environment.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def setUp(self):
        _FakeAsyncClient.calls = []

    def _token(self, **overrides):
        now = datetime.now(timezone.utc)
        payload = {
            "sub": "user-valid",
            "role": "free",
            "iss": "astrobot-auth-pub",
            "aud": "chatbot-test",
            "iat": now,
            "exp": now + timedelta(minutes=5),
        }
        payload.update(overrides)
        return jwt.encode(payload, self._private_key_pem, algorithm="RS256")

    def _assert_unauthorized(self, token):
        with self.assertRaises(HTTPException) as context:
            self.routes_user.get_current_user(authorization=f"Bearer {token}")
        self.assertEqual(401, context.exception.status_code)

    def test_valid_registered_token_is_accepted(self):
        user = self.routes_user.get_current_user(authorization=f"Bearer {self._token()}")

        self.assertEqual("user-valid", user.sub)
        self.assertEqual("free", user.role)

    def test_valid_guest_token_is_accepted(self):
        user = self.routes_user.get_current_user(
            authorization=f"Bearer {self._token(sub='anon-device-id-123456', role='free')}"
        )

        self.assertEqual("anon-device-id-123456", user.sub)

    def test_altered_signature_is_rejected(self):
        header, payload, _ = self._token().split(".")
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

    def test_missing_token_is_rejected(self):
        with self.assertRaises(HTTPException) as context:
            self.routes_user.get_current_user(authorization=None)
        self.assertEqual(401, context.exception.status_code)

    def test_privacy_contract_is_unchanged_for_valid_token(self):
        user = self.routes_user.get_current_user(authorization=f"Bearer {self._token()}")
        with patch.object(self.routes_user.httpx, "AsyncClient", _FakeAsyncClient):
            response = asyncio.run(self.routes_user.update_privacy({"marketing_consent": True}, user))

        self.assertEqual({"status": "ok"}, response)
        self.assertEqual(["put", "post"], [call[0] for call in _FakeAsyncClient.calls])

    def test_delete_contract_is_unchanged_for_valid_token(self):
        user = self.routes_user.get_current_user(authorization=f"Bearer {self._token()}")
        with patch.object(self.routes_user.httpx, "AsyncClient", _FakeAsyncClient):
            response = asyncio.run(self.routes_user.delete_user(user))

        self.assertEqual({"status": "ok"}, response)
        self.assertEqual(["put"], [call[0] for call in _FakeAsyncClient.calls])

    def test_guest_cookie_contract_is_unchanged_for_valid_token(self):
        user = self.routes_user.get_current_user(
            authorization=f"Bearer {self._token(sub='anon-device-id-123456')}"
        )
        with patch.object(self.routes_user.httpx, "AsyncClient", _FakeAsyncClient):
            response = asyncio.run(self.routes_user.accept_cookies(user))

        self.assertEqual({"status": "ok", "is_guest": True}, response)
        self.assertEqual(["patch"], [call[0] for call in _FakeAsyncClient.calls])

    def test_attribution_revocation_clears_openai_references(self):
        user = self.routes_user.get_current_user(
            authorization=f"Bearer {self._token(sub='anon-device-id-123456')}"
        )
        body = self.routes_user.CheckoutAttributionRevokeRequest(attribution_context_id="ctx-openai")
        with patch.object(self.routes_user, "_owner_subject_hash", return_value="synthetic-owner"), patch.object(
            self.routes_user.httpx, "AsyncClient", _FakeAsyncClient
        ):
            response = asyncio.run(self.routes_user.revoke_checkout_attribution(body, user))

        self.assertEqual({"status": "ok"}, response)
        self.assertEqual(["patch"], [call[0] for call in _FakeAsyncClient.calls])
        payload = _FakeAsyncClient.calls[0][2]["json"]
        self.assertIsNone(payload["openai_oppref"])
        self.assertIsNone(payload["openai_obref"])


if __name__ == "__main__":
    unittest.main()
