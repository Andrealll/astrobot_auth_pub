import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi import BackgroundTasks, HTTPException


ROOT = Path(__file__).resolve().parents[1]
AUTH_ROOT = ROOT.parent / "astrobot_auth"
for path in (str(ROOT), str(AUTH_ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)

import routes_agenda_orders as routes


def _order(**overrides):
    value = {
        "id": "order-1",
        "payment_status": "paid",
        "generation_status": "failed",
        "pdf_status": "not_available",
        "generation_attempts": 1,
        "generation_lease_expires_at": None,
    }
    value.update(overrides)
    return value


class AgendaResumeRouteTests(unittest.TestCase):
    def setUp(self):
        self.env = {
            "AGENDA_RESUME_SECRET": "resume-secret",
            "AGENDA_CHECKPOINT_ROOT": "checkpoints",
            "AGENDA_OUTPUT_ROOT": "outputs",
        }

    def _call(self, order):
        tasks = BackgroundTasks()
        with patch.dict(os.environ, self.env, clear=False), patch.object(
            routes.agenda_orders, "get_agenda_order_for_admin", return_value=order
        ):
            result = routes.resume_agenda_order("order-1", tasks, "resume-secret")
        return result, tasks

    def test_requires_internal_secret(self):
        with patch.dict(os.environ, self.env, clear=False):
            with self.assertRaises(HTTPException) as caught:
                routes.resume_agenda_order("order-1", BackgroundTasks(), "wrong")
        self.assertEqual(401, caught.exception.status_code)

    def test_queues_only_paid_incomplete_reacquirable_order(self):
        result, tasks = self._call(_order())
        self.assertEqual({"status": "queued", "order_id": "order-1"}, result)
        self.assertEqual(1, len(tasks.tasks))
        task = tasks.tasks[0]
        self.assertIs(task.func, routes.process_paid_agenda_order)
        self.assertEqual(("order-1",), task.args)
        self.assertEqual({"checkpoint_root": "checkpoints", "output_root": "outputs"}, task.kwargs)

    def test_rejects_unpaid_completed_and_active_lease(self):
        cases = (
            _order(payment_status="unpaid"),
            _order(generation_status="completed", pdf_status="ready"),
            _order(generation_status="generating", generation_lease_expires_at=(datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()),
        )
        for order in cases:
            with self.subTest(order=order):
                with self.assertRaises(HTTPException) as caught:
                    self._call(order)
                self.assertEqual(409, caught.exception.status_code)

    def test_expired_lease_can_be_queued_and_sql_claim_remains_the_concurrency_guard(self):
        order = _order(
            generation_status="generating",
            generation_lease_expires_at=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
        )
        first, first_tasks = self._call(order)
        second, second_tasks = self._call(order)
        self.assertEqual("queued", first["status"])
        self.assertEqual("queued", second["status"])
        self.assertEqual(1, len(first_tasks.tasks))
        self.assertEqual(1, len(second_tasks.tasks))
        # Both requests may be accepted before either task runs. The existing
        # SQL RPC invoked by process_paid_agenda_order serializes the actual claim.

    def test_requires_worker_paths(self):
        with patch.dict(os.environ, {"AGENDA_RESUME_SECRET": "resume-secret"}, clear=True), patch.object(
            routes.agenda_orders, "get_agenda_order_for_admin", return_value=_order()
        ):
            with self.assertRaises(HTTPException) as caught:
                routes.resume_agenda_order("order-1", BackgroundTasks(), "resume-secret")
        self.assertEqual(503, caught.exception.status_code)


if __name__ == "__main__":
    unittest.main()
