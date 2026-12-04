import http.client
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from pqc_inventory import demo
from pqc_inventory.workbench import Handler, Workbench


class WorkbenchTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        demo.prepare(self.root)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(self.server.server_close)
        self.port = self.server.server_address[1]
        self.server.host_header = f"127.0.0.1:{self.port}"
        self.app = self.server.app = Workbench(self.root, self.root / "scope.json", "unused-openssl", simulated=True)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()
        self.addCleanup(self.stop_server)

    def stop_server(self):
        self.server.shutdown()
        self.thread.join()

    def request(self, method, path, payload=None, origin=None, host=None, use_token=True, use_key=True,
                authorization=None):
        headers = {"Host": host or self.server.host_header}
        if use_key:
            headers["Authorization"] = authorization or "Basic " + self.app.authorization
        if method != "GET":
            headers["Origin"] = origin or f"http://{self.server.host_header}"
            if use_token:
                headers["X-Workbench-Token"] = self.app.token
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_mutations_require_local_host_origin_and_token(self):
        path = "/api/runs"
        self.assertEqual(self.request("GET", "/api/state", host="untrusted.example.test")[0], 403)
        self.assertEqual(self.request("POST", path, origin="https://untrusted.example.test")[0], 403)
        self.assertEqual(self.request("POST", path, use_token=False)[0], 403)
        self.assertIsNone(self.app.active)

    def test_live_inventory_requires_private_workbench_key(self):
        app = self.server.app = Workbench(self.root, self.root / "scope.json", "unused-openssl")
        self.assertEqual(self.request("GET", "/api/state", use_key=False)[0], 401)
        path = f"/api/runs/{demo.INITIAL_SCAN}/inventory.json"
        self.assertEqual(self.request("GET", path, authorization="Basic invalid")[0], 401)
        self.assertEqual(self.request("GET", path, authorization="Basic " + app.authorization)[0], 200)
        self.assertEqual((self.root / "access-key").stat().st_mode & 0o777, 0o600)

    def test_demo_requires_private_workbench_key(self):
        self.assertEqual(self.request("GET", "/api/state", use_key=False)[0], 401)
        self.assertEqual(self.request("POST", "/api/runs", use_key=False)[0], 401)
        self.assertIsNone(self.app.active)

    def test_demo_cancels_without_starting_a_network_process(self):
        with patch("pqc_inventory.workbench.subprocess.Popen", side_effect=AssertionError):
            status, body = self.request("POST", "/api/runs")
            self.assertEqual(status, 202)
            run_id = json.loads(body)["id"]
            self.assertEqual(self.request("POST", "/api/runs")[0], 409)
            self.assertEqual(self.request("POST", f"/api/runs/{run_id}/cancel")[0], 202)
            self.app.worker.join(3)
            run = next(run for run in self.app.state()["runs"] if run["id"] == run_id)
            self.assertEqual(run["status"], "cancelled")
            self.assertEqual(self.request("GET", f"/api/runs/{run_id}/inventory.json")[0], 404)
        status, body = self.request("GET", f"/api/runs/{demo.INITIAL_SCAN}/inventory.json")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["simulated"])

    def test_task_edit_persists_with_linked_advisory(self):
        task = {"title": "Verify synthetic certificate", "asset": "Archive Console", "priority": "high",
                "status": "open", "advisory": "nsa-2026", "notes": "A local QA example."}
        status, body = self.request("POST", "/api/tasks", task)
        self.assertEqual(status, 201)
        task_id = json.loads(body)["id"]
        task["status"] = "done"
        self.assertEqual(self.request("PATCH", f"/api/tasks/{task_id}", task)[0], 200)
        _, body = self.request("GET", "/api/state")
        saved = next(task for task in json.loads(body)["tasks"] if task["id"] == task_id)
        self.assertEqual(saved["status"], "done")

    def test_watchdog_stops_child_when_workbench_pipe_closes(self):
        result = self.root / "untracked-child"
        started = self.root / "started"
        body = ("import sys,time; from pathlib import Path; "
                "Path(sys.argv[1]).touch(); time.sleep(1); Path(sys.argv[2]).touch()")
        command = [
            sys.executable, "-m", "pqc_inventory.runner", "5", "-",
            sys.executable, "-c", body, str(started), str(result),
        ]
        with subprocess.Popen(command, stdin=subprocess.PIPE) as watchdog:
            deadline = time.monotonic() + 3
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(started.exists())
            watchdog.stdin.close()
            self.assertEqual(watchdog.wait(timeout=3), 125)
        self.assertFalse(result.exists())
