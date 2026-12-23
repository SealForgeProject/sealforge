#!/usr/bin/env python3
"""Fake-HTTP-server tests for the runnable CI SHA-256 download verification sample."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/download-verified-artifact.py"
JOB_ID = "6cb4037c-b925-47bd-9160-47456f88417b"
FIXTURE_KEY = "sf_fixture-not-a-real-credential"


class FakeSealForge:
    def __init__(self):
        self.requests: list[tuple[str, str]] = []
        self.status_responses: list[tuple[int, dict, dict]] = []
        self.download_responses: list[tuple[int, bytes, dict, int | None]] = []
        self.lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):  # noqa: N802
                with owner.lock:
                    owner.requests.append(("GET", self.path))
                    if self.path == f"/api/v1/jobs/{JOB_ID}":
                        response = owner.status_responses.pop(0) if len(owner.status_responses) > 1 else owner.status_responses[0]
                        status, body, headers = response
                        self._send_json(status, body, headers)
                    elif self.path == f"/api/v1/jobs/{JOB_ID}/download":
                        status, body, headers, length = owner.download_responses.pop(0) if len(owner.download_responses) > 1 else owner.download_responses[0]
                        self._send_download(status, body, headers, length)
                    else:
                        self._send_json(404, {"error": "not found"}, {})
                return

            def do_POST(self):  # noqa: N802
                with owner.lock:
                    owner.requests.append(("POST", self.path))
                self._send_json(405, {"error": "submit not allowed"}, {})

            def log_message(self, *args):
                pass

            def _send_json(self, status: int, body: dict, headers: dict):
                data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data)

            def _send_download(self, status: int, body: bytes, headers: dict, content_length: int | None):
                self.send_response(status)
                self.send_header("Content-Type", "application/octet-stream")
                declared = len(body) if content_length is None else content_length
                self.send_header("Content-Length", str(declared))
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)
                if content_length is not None and content_length > len(body):
                    self.close_connection = True
                    try:
                        self.connection.close()
                    except OSError:
                        pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class SignedDownloadVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.target = self.directory / "installer-signed.exe"
        self.original_target = b"original-existing-installer"
        self.target.write_bytes(self.original_target)
        self.payload = b"signed-artifact-fixture-bytes" * 64

    def tearDown(self):
        self.temp.cleanup()

    def make_server(self, *, expected_sha: str | None = None, payload: bytes | None = None):
        server = FakeSealForge()
        self.addCleanup(server.close)
        body = self.payload if payload is None else payload
        digest = expected_sha if expected_sha is not None else hashlib.sha256(body).hexdigest()
        ready = {"jobId": JOB_ID, "status": "ReadyForDownload"}
        if digest != "__MISSING__":
            ready["outputSha256"] = digest
        server.status_responses = [(200, ready, {})]
        server.download_responses = [(200, body, {}, None)]
        return server

    def run_script(self, server: FakeSealForge, *extra: str, poll_interval: str = "0.01"):
        env = os.environ.copy()
        env["SEALFORGE_TEST_API_KEY"] = FIXTURE_KEY
        command = [
            sys.executable,
            str(SCRIPT),
            "--base-url", server.url,
            "--job-id", JOB_ID,
            "--output", str(self.target),
            "--api-key-env", "SEALFORGE_TEST_API_KEY",
            "--poll-interval", poll_interval,
            "--timeout", "5",
            *extra,
        ]
        return subprocess.run(command, capture_output=True, text=True, env=env, timeout=20)

    def temp_files(self):
        return [path.name for path in self.directory.iterdir() if path.name != self.target.name]

    def assert_failed_preserving_target(self, result, expected_exit: int):
        self.assertEqual(expected_exit, result.returncode, result.stderr)
        self.assertEqual(self.original_target, self.target.read_bytes())
        self.assertEqual([], self.temp_files())
        self.assertNotIn(FIXTURE_KEY, result.stdout + result.stderr)

    def test_success_downloads_verifies_and_atomically_replaces_target(self):
        server = self.make_server()
        result = self.run_script(server)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(self.payload, self.target.read_bytes())
        self.assertEqual([], self.temp_files())
        self.assertNotIn(FIXTURE_KEY, result.stdout + result.stderr)
        self.assertEqual([("GET", f"/api/v1/jobs/{JOB_ID}"), ("GET", f"/api/v1/jobs/{JOB_ID}/download")],
                         server.requests)

    def test_one_changed_byte_fails_and_preserves_target(self):
        original = self.payload
        tampered = bytearray(original)
        tampered[len(tampered) // 2] ^= 0x01
        server = self.make_server(expected_sha=hashlib.sha256(original).hexdigest(), payload=bytes(tampered))
        result = self.run_script(server)
        self.assert_failed_preserving_target(result, 7)
        self.assertIn("SHA256_MISMATCH", result.stderr)

    def test_truncated_download_fails_and_preserves_target(self):
        server = self.make_server()
        server.download_responses = [(200, self.payload[:10], {}, len(self.payload))]
        result = self.run_script(server)
        self.assert_failed_preserving_target(result, 6)
        self.assertIn("INCOMPLETE_TRANSFER", result.stderr)

    def test_missing_digest_fails_closed(self):
        server = self.make_server(expected_sha="__MISSING__")
        result = self.run_script(server)
        self.assert_failed_preserving_target(result, 5)
        self.assertIn("MISSING_OUTPUT_SHA256", result.stderr)
        self.assertEqual([("GET", f"/api/v1/jobs/{JOB_ID}")], server.requests)

    def test_invalid_digest_fails_closed(self):
        server = self.make_server(expected_sha="NOT-A-SHA256")
        result = self.run_script(server)
        self.assert_failed_preserving_target(result, 5)
        self.assertIn("INVALID_OUTPUT_SHA256", result.stderr)

    def test_http_error_body_is_not_saved_as_artifact(self):
        server = self.make_server()
        server.download_responses = [(500, b"HTTP-ERROR-BODY-NOT-AN-ARTIFACT", {}, None)]
        result = self.run_script(server)
        self.assert_failed_preserving_target(result, 6)
        self.assertIn("HTTP_500", result.stderr)
        self.assertNotIn("HTTP-ERROR-BODY", self.target.read_bytes().decode("latin1"))

    def test_401_and_403_do_not_loop_or_submit(self):
        for code in (401, 403):
            with self.subTest(code=code):
                server = FakeSealForge()
                self.addCleanup(server.close)
                server.status_responses = [(code, {"error": "denied"}, {})]
                server.download_responses = [(200, self.payload, {}, None)]
                result = self.run_script(server)
                self.assert_failed_preserving_target(result, 3)
                self.assertEqual([("GET", f"/api/v1/jobs/{JOB_ID}")], server.requests)

    def test_429_honors_retry_after_before_polling_again(self):
        server = self.make_server()
        server.status_responses = [
            (429, {"error": "limited"}, {"Retry-After": "0"}),
            (200, {
                "jobId": JOB_ID,
                "status": "ReadyForDownload",
                "outputSha256": hashlib.sha256(self.payload).hexdigest(),
            }, {}),
        ]
        result = self.run_script(server)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(3, len(server.requests))
        self.assertEqual(("GET", f"/api/v1/jobs/{JOB_ID}"), server.requests[0])
        self.assertEqual(("GET", f"/api/v1/jobs/{JOB_ID}"), server.requests[1])
        self.assertEqual(("GET", f"/api/v1/jobs/{JOB_ID}/download"), server.requests[2])

    def test_blocked_token_state_reports_operator_action_without_new_submission(self):
        server = FakeSealForge()
        self.addCleanup(server.close)
        server.status_responses = [(200, {"jobId": JOB_ID, "status": "BlockedByTokenState"}, {})]
        server.download_responses = [(200, self.payload, {}, None)]
        result = self.run_script(server)
        self.assert_failed_preserving_target(result, 4)
        self.assertIn("administrator", result.stderr.lower())
        self.assertIn("BLOCKED_BY_TOKEN_STATE", result.stderr)
        self.assertEqual([("GET", f"/api/v1/jobs/{JOB_ID}")], server.requests)

    def test_terminal_failed_status_does_not_submit_new_job(self):
        server = FakeSealForge()
        self.addCleanup(server.close)
        server.status_responses = [(200, {"jobId": JOB_ID, "status": "Failed"}, {})]
        server.download_responses = [(200, self.payload, {}, None)]
        result = self.run_script(server)
        self.assert_failed_preserving_target(result, 4)
        self.assertEqual([("GET", f"/api/v1/jobs/{JOB_ID}")], server.requests)


if __name__ == "__main__":
    unittest.main()
