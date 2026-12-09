import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException


ROOT = Path(__file__).resolve().parents[1]
AUTH_ROOT = ROOT.parent / "astrobot_auth"
for path in (str(ROOT), str(AUTH_ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)

import routes_analytics_delivery as routes


class AnalyticsDeliveryRouteTests(unittest.TestCase):
    @patch.object(routes, "deliver_confirmed_oroscopo_v2_purchases")
    @patch.object(routes, "deliver_confirmed_tema_v2_purchases")
    def test_authenticated_scheduler_aggregates_tema_and_oroscopo(self, tema, oroscopo):
        tema.return_value = {"candidates": 2, "sent": 1, "failed": 0, "skipped": 1}
        oroscopo.return_value = {"candidates": 3, "sent": 2, "failed": 1, "skipped": 0}
        with patch.dict(os.environ, {"ANALYTICS_DELIVERY_SECRET": "scheduler-secret"}, clear=False):
            result = routes.deliver_confirmed_purchases("scheduler-secret")

        self.assertEqual({"candidates": 5, "sent": 3, "failed": 1, "skipped": 1}, result)
        tema.assert_called_once_with()
        oroscopo.assert_called_once_with()

    def test_scheduler_requires_its_existing_secret(self):
        with patch.dict(os.environ, {"ANALYTICS_DELIVERY_SECRET": "scheduler-secret"}, clear=False):
            with self.assertRaises(HTTPException) as caught:
                routes.deliver_confirmed_purchases("wrong-secret")

        self.assertEqual(401, caught.exception.status_code)


if __name__ == "__main__":
    unittest.main()
