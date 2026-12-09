import json
import os
import sys
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import analytics_delivery_cron


class _Response:
    status = 200

    def read(self):
        return json.dumps({"candidates": 1, "sent": 1, "failed": 0, "skipped": 0}).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class AnalyticsDeliveryCronTests(unittest.TestCase):
    def test_posts_only_to_https_endpoint_with_authenticated_header(self):
        with patch.dict(os.environ, {"ANALYTICS_DELIVERY_ENDPOINT": "https://auth.example/internal/analytics/deliver-confirmed-purchases", "ANALYTICS_DELIVERY_SECRET": "synthetic"}, clear=False), patch.object(analytics_delivery_cron, "urlopen", return_value=_Response()) as open_request:
            self.assertEqual(1, analytics_delivery_cron.run()["sent"])
        request = open_request.call_args.args[0]
        self.assertEqual("POST", request.get_method())
        self.assertEqual("synthetic", request.get_header("X-analytics-delivery-secret"))

    def test_rejects_missing_or_non_https_configuration(self):
        with patch.dict(os.environ, {"ANALYTICS_DELIVERY_ENDPOINT": "http://localhost", "ANALYTICS_DELIVERY_SECRET": "synthetic"}, clear=False):
            with self.assertRaisesRegex(RuntimeError, "configuration_missing"):
                analytics_delivery_cron.run()


if __name__ == "__main__":
    unittest.main()
