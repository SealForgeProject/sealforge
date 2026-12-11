#!/usr/bin/env python3
"""Owner-run physical token E2E through the real permission-authorized API."""
import argparse
import json
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True, help="Deployed HTTPS origin")
    parser.add_argument("--assignment-id", required=True, help="Explicit API-client Signing Permission UUID")
    parser.add_argument("--api-key-file", required=True, type=Path, help="Owner-only API credential file; never a PIN")
    parser.add_argument("--test-file", required=True, type=Path, help="Unsigned EXE/DLL sample, at most 16 MiB")
    parser.add_argument("--ca-file", type=Path, help="HTTPS CA trust file; defaults to system trust")
    parser.add_argument("--signing-ca-file", type=Path, help="Signing/TSA CA bundle for independent osslsigncode verification")
    parser.add_argument("--timeout", type=int, default=180, help="Maximum job wait in seconds")
    args = parser.parse_args()
    origin = urllib.parse.urlsplit(args.base_url)
    if origin.scheme != "https" or not origin.netloc or origin.username or origin.password or origin.query or origin.fragment or origin.path not in ("", "/"):
        parser.error("base-url must be a credential-free HTTPS origin")
    try:
        if str(uuid.UUID(args.assignment_id)) != args.assignment_id:
            raise ValueError()
    except ValueError:
        parser.error("assignment-id must be the complete canonical UUID from Signing Permissions")
    if not 1 <= args.timeout <= 900:
        parser.error("timeout must be between 1 and 900 seconds")
    key_stat = args.api_key_file.lstat()
    if not stat.S_ISREG(key_stat.st_mode) or key_stat.st_uid != os.getuid() or key_stat.st_mode & 0o077:
        parser.error("api-key-file must be a regular owner-only file owned by this user")
    key = args.api_key_file.read_text().strip()
    if not key.startswith("sf_") or any(c.isspace() for c in key):
        parser.error("api-key-file does not contain one API credential")
    if not args.test_file.is_file() or not 0 < args.test_file.stat().st_size <= 16 * 1024 * 1024:
        parser.error("test-file must be a nonempty sample of at most 16 MiB")
    if args.test_file.suffix.lower() not in (".exe", ".dll") or any(ord(c) < 32 or c == '"' for c in args.test_file.name):
        parser.error("test-file must have a safe EXE/DLL filename")
    verifier = shutil.which("osslsigncode")
    if verifier is None:
        parser.error("osslsigncode is required for independent verification")
    context = ssl.create_default_context(cafile=str(args.ca_file) if args.ca_file else None)
    base_url = args.base_url.rstrip("/")

    def request(path, data=None, content_type=None):
        headers = {"Authorization": "Bearer " + key, "Accept": "application/json"}
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(base_url + path, data=data, headers=headers)
        # Redirects could leak the API credential to another origin; reject them.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
        with opener.open(req, timeout=30) as response:
            return response.read()

    permissions = json.loads(request("/api/v1/signing-permissions"))
    if not any(p.get("assignmentId") == args.assignment_id for p in permissions):
        raise RuntimeError("The API client has no usable permission with this assignmentId")
    boundary = "sealforge-" + uuid.uuid4().hex
    prefix = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"assignmentId\"\r\n\r\n{args.assignment_id}\r\n"
              f"--{boundary}\r\nContent-Disposition: form-data; name=\"artifact\"; filename=\"{args.test_file.name}\"\r\n"
              "Content-Type: application/octet-stream\r\n\r\n").encode()
    payload = prefix + args.test_file.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    job = json.loads(request("/api/v1/jobs", payload, "multipart/form-data; boundary=" + boundary))
    job_id = str(uuid.UUID(job["jobId"]))
    print("Submitted job", job_id, "through the explicit signing permission")
    deadline = time.monotonic() + args.timeout
    while job.get("status") != "ReadyForDownload":
        if job.get("status") in ("Failed", "Cancelled", "Expired", "BlockedByTokenState", "AwaitingAdminApproval"):
            raise RuntimeError("Signing did not complete: " + str(job.get("status")) + "/" + str(job.get("errorCode")))
        if time.monotonic() >= deadline:
            raise RuntimeError("Signing did not complete within the bounded timeout; inspect the job in Admin Jobs")
        time.sleep(2)
        job = json.loads(request("/api/v1/jobs/" + job_id))
    with tempfile.TemporaryDirectory(prefix="sealforge-physical-e2e-") as root:
        signed = Path(root) / args.test_file.name
        signed.write_bytes(request("/api/v1/jobs/" + job_id + "/download"))
        command = [verifier, "verify"]
        if args.signing_ca_file:
            command += ["-CAfile", str(args.signing_ca_file)]
        command += ["-in", str(signed)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError("Independent signature verification failed; inspect signing/TSA trust (no signing retry was made)")
    print("PASS: permission-authorized Web/API -> queued Worker -> timestamp/verification -> owner download -> osslsigncode")
    print("Physical token identity must be confirmed by the operator; SoftHSM is not physical-token evidence.")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as error:
        print("FAIL: API returned HTTP", error.code)
        raise SystemExit(1)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print("FAIL:", str(error))
        raise SystemExit(1)
