"""Render Cron entry point for authenticated, server-side analytics delivery."""
from __future__ import annotations

import json
import os
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def run() -> dict[str, int]:
    endpoint = os.getenv("ANALYTICS_DELIVERY_ENDPOINT", "").strip()
    secret = os.getenv("ANALYTICS_DELIVERY_SECRET", "").strip()
    if not endpoint.startswith("https://") or not secret:
        raise RuntimeError("analytics_delivery_cron_configuration_missing")
    request = Request(
        endpoint,
        data=b"",
        method="POST",
        headers={"X-Analytics-Delivery-Secret": secret},
    )
    try:
        with urlopen(request, timeout=30) as response:
            if response.status != 200:
                raise RuntimeError(f"analytics_delivery_http_{response.status}")
            payload = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError) as exc:
        raise RuntimeError("analytics_delivery_request_failed") from exc
    if not isinstance(payload, dict) or not all(isinstance(payload.get(key), int) for key in ("candidates", "sent", "failed", "skipped")):
        raise RuntimeError("analytics_delivery_invalid_response")
    return payload


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True))
