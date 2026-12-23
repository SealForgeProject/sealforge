#!/usr/bin/env python3
"""Download a ReadyForDownload SealForge artifact only after SHA-256 verification.

The script never submits a new job. It polls the existing job ID, reads the
server-provided outputSha256, streams the download into a unique temporary file
next to the target, verifies the digest and atomically replaces the target only
on success. Any failure removes the temporary file and leaves the target intact.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_AUTH = 3
EXIT_JOB_TERMINAL = 4
EXIT_DIGEST_MISSING = 5
EXIT_HTTP_OR_TRANSFER = 6
EXIT_DIGEST_MISMATCH = 7
EXIT_TEMP_CHANGED = 8
EXIT_TARGET_CHANGED = 9

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TERMINAL_FAILURE_STATUSES = {"Failed", "Cancelled", "Rejected", "Expired"}
POLLING_STATUSES = {"Created", "Queued", "PendingApproval", "AwaitingPin", "Processing"}
READY_STATUS = "ReadyForDownload"
BLOCKED_STATUS = "BlockedByTokenState"


class VerificationError(RuntimeError):
    def __init__(self, exit_code: int, token: str, message: str):
        super().__init__(message)
        self.exit_code = exit_code
        self.token = token


def fail(exit_code: int, token: str, message: str) -> None:
    print(f"ERROR [{token}]: {message}", file=sys.stderr)
    raise SystemExit(exit_code)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Poll a SealForge job, download it and verify outputSha256 before replacing the target.")
    parser.add_argument("--base-url", required=True, help="SealForge server origin without /api/v1, e.g. https://sealforge.example.com")
    parser.add_argument("--job-id", required=True, help="Existing job UUID; no new job is created")
    parser.add_argument("--output", required=True, help="Final target path (preserved unless verification succeeds)")
    parser.add_argument("--poll-interval", type=float, default=5.0, help="Seconds between status polls (default: 5)")
    parser.add_argument("--timeout", type=float, default=1800.0, help="Maximum total wait in seconds, including verification and download (default: 1800)")
    parser.add_argument("--input-sha256", help="Optional lowercase SHA-256 of the submitted input; required to match the existing target before waiting and replacement (for in-place signing)")
    parser.add_argument("--api-key-env", default="SEALFORGE_API_KEY", help="Environment variable holding the API key")
    return parser.parse_args(argv)


def auth_headers(api_key: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
        "User-Agent": "SealForge-CI-Verify/1.0",
    }


def retry_after_seconds(headers, default: float = 1.0) -> float:
    value = headers.get("Retry-After") if headers is not None else None
    if not value:
        return default
    try:
        return max(0.0, float(value))
    except ValueError:
        return default


def read_json_response(response) -> dict:
    raw = response.read()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(EXIT_HTTP_OR_TRANSFER, "INVALID_STATUS_JSON", "Status response was not valid JSON") from error
    if not isinstance(payload, dict):
        raise VerificationError(EXIT_HTTP_OR_TRANSFER, "INVALID_STATUS_JSON", "Status response was not a JSON object")
    return payload


def validate_job_identity(payload: dict, job_id: str) -> None:
    value = payload.get("jobId")
    if not isinstance(value, str):
        raise VerificationError(EXIT_HTTP_OR_TRANSFER, "INVALID_STATUS_JOB_ID",
                                "Status response did not contain a jobId string")
    try:
        returned = uuid.UUID(value)
    except ValueError as error:
        raise VerificationError(EXIT_HTTP_OR_TRANSFER, "INVALID_STATUS_JOB_ID",
                                "Status response jobId was not a UUID") from error
    if returned != uuid.UUID(job_id):
        raise VerificationError(EXIT_HTTP_OR_TRANSFER, "JOB_ID_MISMATCH",
                                "Status response jobId did not match the requested job ID")


def fetch_status(base_url: str, job_id: str, api_key: str, deadline: float, poll_interval: float) -> dict:
    url = f"{base_url.rstrip('/')}/api/v1/jobs/{urllib.parse.quote(job_id)}"
    consecutive_5xx = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise VerificationError(EXIT_HTTP_OR_TRANSFER, "POLL_TIMEOUT", "Timed out waiting for the job status")
        request = urllib.request.Request(url, headers=auth_headers(api_key), method="GET")
        wait = poll_interval
        try:
            with urllib.request.urlopen(request, timeout=min(30.0, max(0.05, remaining))) as response:
                status_code = response.status
                payload = read_json_response(response)
                validate_job_identity(payload, job_id)
                consecutive_5xx = 0
        except urllib.error.HTTPError as error:
            code = error.code
            headers = error.headers
            error.close()
            if code == 429:
                wait = min(retry_after_seconds(headers), max(0.0, deadline - time.monotonic()))
            elif code in (401, 403):
                raise VerificationError(EXIT_AUTH, f"HTTP_{code}", "Authentication or scope was rejected; not retrying") from error
            elif code >= 500:
                consecutive_5xx += 1
                if consecutive_5xx >= 5:
                    raise VerificationError(EXIT_HTTP_OR_TRANSFER, f"HTTP_{code}", "Server error persisted during polling") from error
                wait = min(2.0 ** (consecutive_5xx - 1), max(0.0, deadline - time.monotonic()))
            else:
                raise VerificationError(EXIT_HTTP_OR_TRANSFER, f"HTTP_{code}", "Status request failed") from error
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException) as error:
            consecutive_5xx += 1
            if consecutive_5xx >= 5:
                raise VerificationError(EXIT_HTTP_OR_TRANSFER, "NETWORK_ERROR", "Network error persisted during polling") from error
            wait = min(2.0 ** (consecutive_5xx - 1), max(0.0, deadline - time.monotonic()))
        else:
            status = payload.get("status")
            if status == READY_STATUS:
                return payload
            if status in TERMINAL_FAILURE_STATUSES:
                raise VerificationError(EXIT_JOB_TERMINAL, f"JOB_{status.upper()}",
                                        f"Job reached terminal status {status}; no new job was submitted")
            if status == BLOCKED_STATUS:
                raise VerificationError(EXIT_JOB_TERMINAL, "JOB_BLOCKED_BY_TOKEN_STATE",
                                        "Token key access is locked. An administrator must unlock it; after unlock the same job may be requeued. Rerun this check with the same job ID. No new job was submitted.")
            if status not in POLLING_STATUSES:
                raise VerificationError(EXIT_HTTP_OR_TRANSFER, "UNKNOWN_STATUS", f"Unrecognized job status: {status!r}")
        if wait > 0:
            time.sleep(min(wait, max(0.0, deadline - time.monotonic())))


def expected_digest(payload: dict) -> str:
    value = payload.get("outputSha256")
    if value is None:
        raise VerificationError(EXIT_DIGEST_MISSING, "MISSING_OUTPUT_SHA256",
                                "Server did not provide outputSha256; refusing to claim verification success")
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise VerificationError(EXIT_DIGEST_MISSING, "INVALID_OUTPUT_SHA256",
                                "Server outputSha256 was not 64 lowercase hexadecimal characters")
    return value


def set_response_timeout(response, timeout: float) -> None:
    try:
        sock = response.fp.raw._sock
    except AttributeError:
        return
    try:
        sock.settimeout(timeout)
    except OSError:
        pass


def download_to_temp(base_url: str, job_id: str, api_key: str, destination: Path,
                     deadline: float) -> tuple[Path, str, os.stat_result]:
    url = f"{base_url.rstrip('/')}/api/v1/jobs/{urllib.parse.quote(job_id)}/download"
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise VerificationError(EXIT_HTTP_OR_TRANSFER, "DOWNLOAD_TIMEOUT", "Timed out downloading the artifact")
        request = urllib.request.Request(url, headers=auth_headers(api_key), method="GET")
        fd = -1
        temp_path: Path | None = None
        try:
            with urllib.request.urlopen(request, timeout=min(30.0, max(0.05, remaining))) as response:
                if response.status != 200:
                    raise VerificationError(EXIT_HTTP_OR_TRANSFER, f"HTTP_{response.status}",
                                            "Download endpoint did not return 200")
                content_length_header = response.headers.get("Content-Length")
                expected_length = None
                if content_length_header is not None:
                    try:
                        expected_length = int(content_length_header)
                    except ValueError as error:
                        raise VerificationError(EXIT_HTTP_OR_TRANSFER, "INVALID_CONTENT_LENGTH",
                                                "Download Content-Length was invalid") from error
                fd, temp_name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".part", dir=str(destination.parent))
                temp_path = Path(temp_name)
                hasher = hashlib.sha256()
                received = 0
                with os.fdopen(fd, "wb") as output:
                    fd = -1
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise VerificationError(EXIT_HTTP_OR_TRANSFER, "DOWNLOAD_TIMEOUT",
                                                    "Timed out downloading the artifact")
                        set_response_timeout(response, min(30.0, max(0.05, remaining)))
                        read_chunk = getattr(response, "read1", response.read)
                        chunk = read_chunk(64 * 1024)
                        if not chunk:
                            break
                        output.write(chunk)
                        hasher.update(chunk)
                        received += len(chunk)
                        if expected_length is not None and received > expected_length:
                            raise VerificationError(EXIT_HTTP_OR_TRANSFER, "INCOMPLETE_TRANSFER",
                                                    "Download exceeded the declared Content-Length")
                    output.flush()
                    os.fsync(output.fileno())
                if time.monotonic() > deadline:
                    raise VerificationError(EXIT_HTTP_OR_TRANSFER, "DOWNLOAD_TIMEOUT",
                                            "Timed out downloading the artifact")
                if expected_length is not None and received != expected_length:
                    raise VerificationError(EXIT_HTTP_OR_TRANSFER, "INCOMPLETE_TRANSFER",
                                            "Download ended before the declared Content-Length")
                stat_result = os.stat(temp_path)
                return temp_path, hasher.hexdigest(), stat_result
        except urllib.error.HTTPError as error:
            code = error.code
            headers = error.headers
            error.close()
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
            if code == 429:
                wait = min(retry_after_seconds(headers), max(0.0, deadline - time.monotonic()))
                if wait > 0:
                    time.sleep(wait)
                continue
            if code in (401, 403):
                raise VerificationError(EXIT_AUTH, f"HTTP_{code}", "Download authentication or permission was rejected; not retrying") from error
            raise VerificationError(EXIT_HTTP_OR_TRANSFER, f"HTTP_{code}", "Download request failed; error body was discarded") from error
        except VerificationError:
            if fd >= 0:
                os.close(fd)
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
            raise
        except Exception as error:
            if fd >= 0:
                os.close(fd)
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
            if time.monotonic() >= deadline:
                raise VerificationError(EXIT_HTTP_OR_TRANSFER, "DOWNLOAD_TIMEOUT",
                                        "Timed out downloading the artifact") from error
            if isinstance(error, (OSError, TimeoutError, http.client.HTTPException)):
                raise VerificationError(EXIT_HTTP_OR_TRANSFER, "DOWNLOAD_FAILED", "Download failed before completion") from error
            raise


def target_identity(path: Path):
    try:
        current = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise VerificationError(EXIT_TARGET_CHANGED, "TARGET_STAT_FAILED",
                                "Could not inspect the output target") from error
    return (current.st_dev, current.st_ino, current.st_mode, current.st_size,
            current.st_mtime_ns, current.st_ctime_ns)


def acquire_target_lock(destination: Path, deadline: float) -> int:
    identity = hashlib.sha256(
        str(destination.resolve(strict=False)).encode("utf-8")).hexdigest()
    lock_directory = Path(tempfile.gettempdir()) / "sealforge-verify-locks"
    try:
        lock_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock_path = lock_directory / f"{identity}.lock"
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError as error:
        raise VerificationError(EXIT_TARGET_CHANGED, "TARGET_LOCK_FAILED",
                                "Could not open the shared output-target lock") from error
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError as error:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise VerificationError(EXIT_TARGET_CHANGED, "TARGET_LOCK_TIMEOUT",
                                            "Timed out waiting for another verifier targeting the same output path") from error
                time.sleep(min(0.05, remaining))
    except BaseException:
        os.close(fd)
        raise


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_target_unchanged(destination: Path, baseline, input_sha256: str | None) -> None:
    current = target_identity(destination)
    if current != baseline:
        raise VerificationError(EXIT_TARGET_CHANGED, "TARGET_CHANGED",
                                "Output target was created, deleted or changed while waiting; refusing to overwrite it")
    if input_sha256 is not None:
        if current is None or not stat.S_ISREG(current[2]):
            raise VerificationError(EXIT_TARGET_CHANGED, "INPUT_DIGEST_MISMATCH",
                                    "Existing output target is not the submitted input file")
        try:
            matches = hmac.compare_digest(sha256_file(destination), input_sha256)
        except OSError as error:
            raise VerificationError(EXIT_TARGET_CHANGED, "TARGET_STAT_FAILED",
                                    "Could not read the existing output target") from error
        if not matches:
            raise VerificationError(EXIT_TARGET_CHANGED, "INPUT_DIGEST_MISMATCH",
                                    "Existing output target no longer matches the submitted input SHA-256")


def verify_unchanged_and_replace(temp_path: Path, captured: os.stat_result,
                                 expected_sha256: str, destination: Path,
                                 target_baseline, input_sha256: str | None) -> None:
    current = os.stat(temp_path)
    if (current.st_dev, current.st_ino) != (captured.st_dev, captured.st_ino):
        temp_path.unlink(missing_ok=True)
        raise VerificationError(EXIT_TEMP_CHANGED, "TEMP_FILE_CHANGED",
                                "Temporary download was replaced before publication")
    hasher = hashlib.sha256()
    with open(temp_path, "rb") as source:
        handle_stat = os.fstat(source.fileno())
        if (handle_stat.st_dev, handle_stat.st_ino, handle_stat.st_size) != (
                captured.st_dev, captured.st_ino, captured.st_size):
            temp_path.unlink(missing_ok=True)
            raise VerificationError(EXIT_TEMP_CHANGED, "TEMP_FILE_CHANGED",
                                    "Temporary download changed before publication")
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    if not hmac.compare_digest(hasher.hexdigest(), expected_sha256):
        temp_path.unlink(missing_ok=True)
        raise VerificationError(EXIT_TEMP_CHANGED, "TEMP_FILE_CHANGED",
                                "Temporary download changed before publication")
    after = os.stat(temp_path)
    if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
            captured.st_dev, captured.st_ino, captured.st_size, captured.st_mtime_ns):
        temp_path.unlink(missing_ok=True)
        raise VerificationError(EXIT_TEMP_CHANGED, "TEMP_FILE_CHANGED",
                                "Temporary download changed before publication")
    verify_target_unchanged(destination, target_baseline, input_sha256)
    os.replace(temp_path, destination)


def run(argv: list[str]) -> int:
    args = parse_args(argv)
    deadline = time.monotonic() + args.timeout
    try:
        uuid.UUID(args.job_id)
    except ValueError:
        fail(EXIT_USAGE, "INVALID_JOB_ID", "--job-id must be a UUID")
    if args.poll_interval < 0 or args.timeout <= 0:
        fail(EXIT_USAGE, "INVALID_ARGUMENT", "Poll interval must be non-negative and timeout must be positive")
    if args.input_sha256 is not None and not SHA256_RE.fullmatch(args.input_sha256):
        fail(EXIT_USAGE, "INVALID_INPUT_SHA256", "--input-sha256 must be 64 lowercase hexadecimal characters")
    api_key = os.environ.get(args.api_key_env)
    if not api_key:
        fail(EXIT_USAGE, "MISSING_API_KEY", f"Environment variable {args.api_key_env} is not set")
    destination = Path(args.output)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        fail(EXIT_HTTP_OR_TRANSFER, "OUTPUT_DIRECTORY", f"Cannot create output directory: {error}")

    lock_fd = None
    try:
        lock_fd = acquire_target_lock(destination, deadline)
        target_baseline = target_identity(destination)
        if args.input_sha256 is not None:
            verify_target_unchanged(destination, target_baseline, args.input_sha256)
        payload = fetch_status(args.base_url, args.job_id, api_key, deadline, args.poll_interval)
        digest = expected_digest(payload)
        temp_path, downloaded_digest, stat_result = download_to_temp(
            args.base_url, args.job_id, api_key, destination, deadline)
        try:
            if not hmac.compare_digest(downloaded_digest, digest):
                temp_path.unlink(missing_ok=True)
                raise VerificationError(EXIT_DIGEST_MISMATCH, "SHA256_MISMATCH",
                                        "Downloaded artifact SHA-256 did not match outputSha256")
            verify_unchanged_and_replace(temp_path, stat_result, digest, destination,
                                         target_baseline, args.input_sha256)
        except Exception:
            temp_path.unlink(missing_ok=True)
            raise
    except VerificationError as error:
        fail(error.exit_code, error.token, str(error))
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
    print(f"Verified SHA-256 {digest} and saved {destination}")
    return EXIT_OK


def main() -> int:
    try:
        return run(sys.argv[1:])
    except SystemExit as error:
        return int(error.code) if isinstance(error.code, int) else 1


if __name__ == "__main__":
    raise SystemExit(main())
