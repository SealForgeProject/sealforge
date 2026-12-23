#!/usr/bin/env python3
"""Fake-HTTP-server tests for the runnable CI SHA-256 download verification sample."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/download-verified-artifact.py"
_SCRIPT_SPEC = importlib.util.spec_from_file_location("download_verified_artifact_test", SCRIPT)
SCRIPT_MODULE = importlib.util.module_from_spec(_SCRIPT_SPEC)
_SCRIPT_SPEC.loader.exec_module(SCRIPT_MODULE)
JOB_ID = "6cb4037c-b925-47bd-9160-47456f88417b"
FIXTURE_KEY = "sf_fixture-not-a-real-credential"


class FakeSealForge:
    def __init__(self):
        self.requests: list[tuple[str, str]] = []
        self.status_responses: list[tuple[int, dict, dict]] = []
        self.download_responses: list[tuple[int, bytes, dict, int | None]] = []
        self.status_delay = 0.0
        self.status_callback = None
        self.download_chunk_delay = 0.0
        self.download_chunk_size = 64 * 1024
        self.lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):  # noqa: N802
                status_request = False
                response = None
                download_response = None
                with owner.lock:
                    owner.requests.append(("GET", self.path))
                    if self.path == f"/api/v1/jobs/{JOB_ID}":
                        status_request = True
                        response = owner.status_responses.pop(0) if len(owner.status_responses) > 1 else owner.status_responses[0]
                    elif self.path == f"/api/v1/jobs/{JOB_ID}/download":
                        download_response = owner.download_responses.pop(0) if len(owner.download_responses) > 1 else owner.download_responses[0]
                if status_request:
                    if owner.status_callback is not None:
                        owner.status_callback()
                    if owner.status_delay > 0:
                        time.sleep(owner.status_delay)
                    status, body, headers = response
                    self._send_json(status, body, headers)
                elif download_response is not None:
                    status, body, headers, length = download_response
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
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    for key, value in headers.items():
                        self.send_header(key, value)
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def _send_download(self, status: int, body: bytes, headers: dict, content_length: int | None):
                declared = len(body) if content_length is None else content_length
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(declared))
                    for key, value in headers.items():
                        self.send_header(key, value)
                    self.end_headers()
                    if status == 200 and owner.download_chunk_delay > 0:
                        for offset in range(0, len(body), owner.download_chunk_size):
                            self.wfile.write(body[offset:offset + owner.download_chunk_size])
                            self.wfile.flush()
                            time.sleep(owner.download_chunk_delay)
                    else:
                        self.wfile.write(body)
                    if content_length is not None and content_length > len(body):
                        self.close_connection = True
                        try:
                            self.connection.close()
                        except OSError:
                            pass
                except (BrokenPipeError, ConnectionResetError):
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

    def script_command(self, server: FakeSealForge, *extra: str, poll_interval: str = "0.01",
                       timeout: str = "5"):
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
            "--timeout", timeout,
            *extra,
        ]
        return command, env

    def run_script(self, server: FakeSealForge, *extra: str, poll_interval: str = "0.01",
                   timeout: str = "5"):
        command, env = self.script_command(server, *extra, poll_interval=poll_interval, timeout=timeout)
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

    def test_single_overall_deadline_covers_polling_and_download_retry(self):
        server = self.make_server()
        digest = hashlib.sha256(self.payload).hexdigest()
        server.status_responses = [
            (429, {"error": "limited"}, {"Retry-After": "1"}),
            (200, {"jobId": JOB_ID, "status": "ReadyForDownload", "outputSha256": digest}, {}),
        ]
        server.download_responses = [
            (429, b'{"error":"limited"}', {"Retry-After": "1"}, None),
            (200, self.payload, {}, None),
        ]
        started = time.monotonic()
        result = self.run_script(server, timeout="1.5")
        elapsed = time.monotonic() - started
        self.assert_failed_preserving_target(result, 6)
        self.assertIn("DOWNLOAD_TIMEOUT", result.stderr)
        self.assertLess(elapsed, 1.9)

    def test_download_read_loop_is_bounded_by_single_deadline(self):
        server = self.make_server(payload=b"x" * 1024)
        server.download_chunk_delay = 0.12
        server.download_chunk_size = 64
        started = time.monotonic()
        result = self.run_script(server, timeout="0.5")
        elapsed = time.monotonic() - started
        self.assert_failed_preserving_target(result, 6)
        self.assertIn("DOWNLOAD_TIMEOUT", result.stderr)
        self.assertLess(elapsed, 1.0)

    def test_target_created_deleted_or_changed_while_waiting_aborts(self):
        cases = ("created", "deleted", "modified")
        for case in cases:
            with self.subTest(case=case):
                self.target.write_bytes(self.original_target)
                server = self.make_server()
                replacement = b"concurrent-writer-bytes"

                def mutate(case=case, replacement=replacement):
                    if case == "created":
                        self.target.write_bytes(replacement)
                    elif case == "deleted":
                        self.target.unlink(missing_ok=True)
                    else:
                        self.target.write_bytes(replacement)

                if case == "created":
                    self.target.unlink()
                server.status_callback = mutate
                result = self.run_script(server)
                self.assertEqual(9, result.returncode, result.stderr)
                self.assertIn("TARGET_CHANGED", result.stderr)
                if case == "deleted":
                    self.assertFalse(self.target.exists())
                elif case == "created":
                    self.assertEqual(replacement, self.target.read_bytes())
                else:
                    self.assertEqual(replacement, self.target.read_bytes())
                self.assertEqual([], self.temp_files())

    def test_in_place_input_digest_must_match_before_waiting_and_replacement(self):
        digest = hashlib.sha256(self.original_target).hexdigest()
        mismatch = "0" * 64 if digest != "0" * 64 else "1" * 64
        server = self.make_server()
        result = self.run_script(server, "--input-sha256", mismatch)
        self.assert_failed_preserving_target(result, 9)
        self.assertIn("INPUT_DIGEST_MISMATCH", result.stderr)
        self.assertEqual([], server.requests)

        server = self.make_server()
        server.status_callback = lambda: self.target.write_bytes(b"changed-in-place")
        result = self.run_script(server, "--input-sha256", digest)
        self.assertEqual(9, result.returncode, result.stderr)
        self.assertIn("TARGET_CHANGED", result.stderr)
        self.assertEqual(b"changed-in-place", self.target.read_bytes())
        self.assertEqual([], self.temp_files())

        self.target.write_bytes(self.original_target)
        server = self.make_server()
        result = self.run_script(server, "--input-sha256", digest)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(self.payload, self.target.read_bytes())
        self.assertEqual([], self.temp_files())

    def test_concurrent_verifier_for_same_target_uses_shared_lock(self):
        held_server = self.make_server(payload=b"held-payload")
        entered = threading.Event()
        release = threading.Event()

        def hold_status():
            entered.set()
            release.wait(timeout=5)

        held_server.status_callback = hold_status
        command, env = self.script_command(held_server, timeout="5")
        first = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True, env=env)
        self.addCleanup(lambda: first.poll() is None and first.kill())
        self.assertTrue(entered.wait(timeout=3))
        second_server = self.make_server(payload=b"second-payload")
        second = self.run_script(second_server, timeout="0.2")
        self.assertEqual(9, second.returncode, second.stderr)
        self.assertIn("TARGET_LOCK_TIMEOUT", second.stderr)
        self.assertEqual(self.original_target, self.target.read_bytes())
        self.assertEqual([], self.temp_files())
        release.set()
        stdout, stderr = first.communicate(timeout=10)
        self.assertEqual(0, first.returncode, stderr)
        self.assertIn("Verified SHA-256", stdout)
        self.assertEqual(b"held-payload", self.target.read_bytes())
        self.assertEqual([], second_server.requests)

    def test_queued_second_verifier_detects_target_changed_after_lock_wait(self):
        first_server = self.make_server(payload=b"new-build-payload")
        entered = threading.Event()
        release = threading.Event()

        def hold_status():
            entered.set()
            release.wait(timeout=5)

        first_server.status_callback = hold_status
        first_command, first_env = self.script_command(first_server, timeout="5")
        first = subprocess.Popen(first_command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True, env=first_env)
        self.addCleanup(lambda: first.poll() is None and first.kill())
        self.assertTrue(entered.wait(timeout=3))

        second_server = self.make_server(payload=b"old-build-payload")
        second_command, second_env = self.script_command(second_server, timeout="5")
        second = subprocess.Popen(second_command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, env=second_env)
        self.addCleanup(lambda: second.poll() is None and second.kill())

        # Wait until the queued process has captured its baseline and is
        # blocked while holding the shared lock file open.
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and second.poll() is None:
            try:
                descriptors = os.listdir(f"/proc/{second.pid}/fd")
                targets = [os.readlink(f"/proc/{second.pid}/fd/{descriptor}")
                           for descriptor in descriptors]
            except OSError:
                targets = []
            if any("sealforge-verify-locks" in target for target in targets):
                break
            time.sleep(0.01)
        else:
            self.fail("queued second verifier did not wait on the shared target lock")

        release.set()
        stdout_first, stderr_first = first.communicate(timeout=10)
        self.assertEqual(0, first.returncode, stderr_first)
        stdout_second, stderr_second = second.communicate(timeout=10)
        self.assertEqual(9, second.returncode, stderr_second)
        self.assertIn("TARGET_CHANGED", stderr_second)
        self.assertEqual(b"new-build-payload", self.target.read_bytes())
        self.assertEqual([], second_server.requests)
        self.assertEqual([], self.temp_files())

    def test_input_digest_read_revalidates_open_file_and_path_identity(self):
        digest = hashlib.sha256(self.original_target).hexdigest()
        deadline = time.monotonic() + 5

        baseline = SCRIPT_MODULE.target_identity(self.target)
        replacement = self.directory / "replacement.exe"
        replacement.write_bytes(b"new-target")

        def replace_path(source, deadline, token="VERIFICATION_TIMEOUT"):
            os.replace(replacement, self.target)
            return digest

        with mock.patch.object(SCRIPT_MODULE, "hash_open_file", side_effect=replace_path):
            with self.assertRaises(SCRIPT_MODULE.VerificationError) as context:
                SCRIPT_MODULE.verify_target_unchanged(
                    self.target, baseline, digest, deadline)
        self.assertEqual("TARGET_CHANGED", context.exception.token)
        self.assertEqual(b"new-target", self.target.read_bytes())

        self.target.write_bytes(self.original_target)
        baseline = SCRIPT_MODULE.target_identity(self.target)
        modified = b"X" + self.original_target[1:]

        def modify_same_inode(source, deadline, token="VERIFICATION_TIMEOUT"):
            with open(self.target, "r+b") as other:
                other.write(modified)
                other.flush()
            return digest

        with mock.patch.object(SCRIPT_MODULE, "hash_open_file", side_effect=modify_same_inode):
            with self.assertRaises(SCRIPT_MODULE.VerificationError) as context:
                SCRIPT_MODULE.verify_target_unchanged(
                    self.target, baseline, digest, deadline)
        self.assertEqual("TARGET_CHANGED", context.exception.token)
        self.assertEqual(modified, self.target.read_bytes())

    def test_final_local_verification_uses_the_overall_deadline_before_replace(self):
        temp_path = self.directory / "verified-download.tmp"
        temp_path.write_bytes(self.payload)
        captured = os.stat(temp_path)
        digest = hashlib.sha256(self.payload).hexdigest()
        baseline = SCRIPT_MODULE.target_identity(self.target)
        deadline = time.monotonic() + 0.05

        def slow_hash(source, deadline, token="VERIFICATION_TIMEOUT"):
            time.sleep(0.1)
            return digest

        with mock.patch.object(SCRIPT_MODULE, "hash_open_file", side_effect=slow_hash):
            with self.assertRaises(SCRIPT_MODULE.VerificationError) as context:
                SCRIPT_MODULE.verify_unchanged_and_replace(
                    temp_path, captured, digest, self.target, baseline, None, deadline)
        self.assertEqual("VERIFICATION_TIMEOUT", context.exception.token)
        self.assertEqual(self.original_target, self.target.read_bytes())
        self.assertFalse(temp_path.exists())

        deadline = time.monotonic() + 0.05
        baseline = SCRIPT_MODULE.target_identity(self.target)
        with mock.patch.object(SCRIPT_MODULE, "hash_open_file", side_effect=slow_hash):
            with self.assertRaises(SCRIPT_MODULE.VerificationError) as context:
                SCRIPT_MODULE.verify_target_unchanged(
                    self.target, baseline, digest, deadline)
        self.assertEqual("VERIFICATION_TIMEOUT", context.exception.token)
        self.assertEqual(self.original_target, self.target.read_bytes())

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
