#!/usr/bin/env python3
"""Runtime smoke test for SealForge's stock Nginx proxy with host-managed TLS.

Uses real Docker Compose, real openssl, and real TLS verification.
Patches require_root in-process for rootless workstation support.
"""

import hashlib
import http.client
import importlib.util
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "sealforge_tls", ROOT / "deploy" / "scripts" / "sealforge-tls.py")
tls = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tls)

# Unique project name per run
_PROJECT = "sealforge-nginx-smoke-" + hashlib.sha256(
    str(os.getpid()).encode()).hexdigest()[:12]


def check_prereqs():
    """Verify docker and openssl are available."""
    for name, cmd in [("docker", "docker"), ("openssl", "openssl")]:
        try:
            subprocess.run([cmd, "--version"], capture_output=True, timeout=10)
        except FileNotFoundError:
            print(f"SKIP: {cmd} not found on PATH", file=sys.stderr)
            sys.exit(0)
        except subprocess.TimeoutExpired:
            print(f"SKIP: {cmd} --version timed out", file=sys.stderr)
            sys.exit(0)


def _run(args, check=True, timeout=60, **kwargs):
    """Run subprocess with check parameter honored.

    capture_output=True is always set internally. Do NOT pass stdout/stderr
    alongside it; callers that need to silence output must omit them.
    """
    result = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    if check and result.returncode != 0:
        raise subprocess.CalledProcessError(
            result.returncode, args, result.stdout, result.stderr)
    return result


def fingerprint(pem_path):
    data = pem_path.read_bytes()
    der = ssl.PEM_cert_to_DER_cert(data.decode("ascii"))
    return hashlib.sha256(der).hexdigest().upper()


def _pick_free_port():
    """Pick a free host port by binding and releasing a socket."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return port


def _scrub_env():
    """Return a clean env dict without Compose/Docker overrides."""
    env = os.environ.copy()
    for key in list(env.keys()):
        if key.startswith(("COMPOSE_", "DOCKER_", "SEALFORGE_", "PKCS11",
                           "TRUST_", "POSTGRES", "DATABASE")):
            env.pop(key, None)
    return env


class NginxRuntimeTests(unittest.TestCase):
    def setUp(self):
        # Patch require_root in-process for rootless support
        self._patch = unittest.mock.patch.object(tls, "require_root",
                                                 lambda: None)
        self._patch.start()
        self.addCleanup(self._patch.stop)

        self.tmpdir = tempfile.mkdtemp(prefix="sealforge-nginx-smoke-")
        self.addCleanup(self._cleanup)
        self.deploy = Path(self.tmpdir) / "deploy"
        self.deploy.mkdir(parents=True)

        # Pick a free host port before writing compose
        self.host_port = _pick_free_port()

        # Resolve the exact nginx image once and pull it
        self._image = self._get_image()
        result = subprocess.run(
            ["docker", "pull", self._image],
            capture_output=True, timeout=120)
        if result.returncode != 0:
            self.fail(f"docker pull failed for {self._image}: "
                      f"{result.stderr.decode()}")

    def _cleanup(self):
        """Clean up Docker resources and fixture directory."""
        env = _scrub_env()
        try:
            _run(["docker", "compose", "--project-directory",
                  str(self.deploy), "-p", _PROJECT,
                  "-f", str(self.compose_file), "down", "-v"],
                 timeout=30, env=env)
        except Exception:
            pass
        try:
            _run(["docker", "network", "rm",
                  f"{_PROJECT}_sealforge"])
        except Exception:
            pass
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _get_image(self):
        """Resolve services.nginx.image from docker compose config."""
        compose_path = ROOT / "docker-compose.yml"
        env = _scrub_env()
        result = _run(["docker", "compose", "--project-directory",
                       str(ROOT), "-f", str(compose_path),
                       "config", "--format", "json"], timeout=30, env=env)
        config = result.stdout.decode()
        parsed = __import__("json").loads(config)
        return parsed["services"]["nginx"]["image"]

    def _write_compose(self, deploy_dir, image, host_port, compose_file):
        """Write fixture docker-compose.yml with no hardcoded network."""
        self.compose_file = compose_file
        compose_file.write_text(
            f"services:\n"
            f"  nginx:\n"
            f"    image: {image}\n"
            f"    restart: unless-stopped\n"
            f"    ports:\n"
            f"      - \"127.0.0.1:{host_port}:443\"\n"
            f"    volumes:\n"
            f"      - type: bind\n"
            f"        source: ./fixture/conf.d\n"
            f"        target: /etc/nginx/conf.d\n"
            f"        read_only: true\n"
            f"        bind:\n"
            f"          create_host_path: false\n"
            f"      - type: bind\n"
            f"        source: ./tls/active\n"
            f"        target: /etc/nginx/sealforge-tls\n"
            f"        read_only: true\n"
            f"        bind:\n"
            f"          create_host_path: false\n"
            f"    depends_on:\n"
            f"      - sealforge-web\n"
            f"  sealforge-web:\n"
            f"    image: {image}\n"
            f"    volumes:\n"
            f"      - type: bind\n"
            f"        source: ./fixture/web\n"
            f"        target: /etc/nginx/conf.d\n"
            f"        read_only: true\n"
            f"        bind:\n"
            f"          create_host_path: false\n",
            encoding="ascii")
        compose_file.chmod(0o644)

    def _setup_fixture(self, deploy_dir):
        """Copy default.conf into fixture conf.d (never rename)."""
        fixture_conf = deploy_dir / "fixture" / "conf.d"
        fixture_conf.mkdir(parents=True)
        shutil.copyfile(
            str(ROOT / "deploy" / "nginx" / "conf.d" / "default.conf"),
            str(fixture_conf / "default.conf"))

        # Write a small web server config for sealforge-web
        web_conf = deploy_dir / "fixture" / "web"
        web_conf.mkdir(parents=True)
        web_conf.joinpath("default.conf").write_text(
            "server {\n"
            "    listen 8080;\n"
            "    server_name _;\n"
            "\n"
            "    location /health {\n"
            "        default_type application/json;\n"
            "        return 200 '{\"status\":\"healthy\"}';\n"
            "    }\n"
            "\n"
            "    location /echo {\n"
            "        default_type application/json;\n"
            "        return 200 "
            "'{\"host\":\"$http_host\",\"real\":\"$http_x_real_ip\","
            "\"xff\":\"$http_x_forwarded_for\",\"proto\":\"$http_x_forwarded_proto\","
            "\"upgrade\":\"$http_upgrade\",\"connection\":\"$http_connection\"}';\n"
            "    }\n"
            "}\n",
            encoding="ascii")

    def _start(self, deploy_dir, compose_file, https_port):
        """Start docker compose stack (all services, not --no-deps)."""
        env = _scrub_env()
        result = _run(["docker", "compose", "--project-directory",
                       str(deploy_dir), "-p", _PROJECT,
                       "-f", str(compose_file), "up", "-d",
                       "--force-recreate", "--no-build",
                       "--pull", "never"], check=False, timeout=120, env=env)
        return result

    def _stop(self, deploy_dir, compose_file):
        """Stop docker compose stack."""
        env = _scrub_env()
        _run(["docker", "compose", "--project-directory",
              str(deploy_dir), "-p", _PROJECT,
              "-f", str(compose_file), "down", "-v"],
             timeout=30, env=env)

    def _tls_cafile(self):
        """Return ca.pem if present, else fullchain.pem."""
        active = self.deploy / "tls" / "active"
        ca = active / "ca.pem"
        if ca.exists():
            return str(ca)
        return str(active / "fullchain.pem")

    def _tls_verify(self, port):
        """Verify TLS connection to the nginx proxy."""
        cafile = self._tls_cafile()
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            tls_conn = ctx.wrap_socket(sock, server_hostname="sealforge.test")
            try:
                # /echo with forged X-Forwarded-For — nginx must replace
                tls_conn.sendall(
                    b"GET /echo HTTP/1.1\r\n"
                    b"Host: sealforge.test\r\n"
                    b"X-Forwarded-For: 1.2.3.4\r\n"
                    b"Connection: close\r\n"
                    b"Upgrade: websocket\r\n"
                    b"User-Agent: nginx-smoke-test/1\r\n\r\n")
                response = http.client.HTTPResponse(tls_conn, method="GET")
                response.begin()
                self.assertEqual(200, response.status)
                body = response.read()
                # Nginx replaces the client-supplied forwarding headers; the
                # peer address is the Docker bridge gateway, so assert the
                # invariants rather than a fixed IP.
                echo = json.loads(body.decode("utf-8"))
                self.assertEqual("sealforge.test", echo["host"])
                self.assertEqual("https", echo["proto"])
                self.assertEqual("websocket", echo["upgrade"])
                self.assertEqual("upgrade", echo["connection"])
                self.assertTrue(echo["real"], "X-Real-IP must not be empty")
                self.assertEqual(echo["real"], echo["xff"],
                                 "X-Forwarded-For must be the direct peer, "
                                 "same as X-Real-IP")
                self.assertNotEqual("1.2.3.4", echo["xff"],
                                    "forged X-Forwarded-For must be dropped")
                # HSTS header present
                hsts = response.getheader("Strict-Transport-Security")
                self.assertIsNotNone(hsts)
                self.assertIn("max-age=31536000", hsts)
            finally:
                tls_conn.close()
        finally:
            sock.close()

    def _tls_verify_health(self, port):
        """Verify TLS connection to /health endpoint."""
        cafile = self._tls_cafile()
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            tls_conn = ctx.wrap_socket(sock, server_hostname="sealforge.test")
            try:
                tls_conn.sendall(
                    b"GET /health HTTP/1.1\r\n"
                    b"Host: sealforge.test\r\n"
                    b"Connection: close\r\n"
                    b"User-Agent: nginx-smoke-test/1\r\n\r\n")
                response = http.client.HTTPResponse(tls_conn, method="GET")
                response.begin()
                self.assertEqual(200, response.status)
            finally:
                tls_conn.close()
        finally:
            sock.close()

    def _generate_ca(self, work):
        """Generate a throwaway CA certificate."""
        key = work / "ca.key"
        cert = work / "ca.pem"
        _run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "30", "-subj", "/CN=smoke-test-ca",
            "-keyout", str(key), "-out", str(cert),
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        # The helper rejects group/world-writable key material
        os.chmod(key, 0o600)
        os.chmod(cert, 0o644)
        return key, cert

    def _generate_leaf(self, work, name, ca_key, ca_cert):
        """Generate a leaf certificate for DNS:sealforge.test."""
        key = work / f"{name}.key"
        csr = work / f"{name}.csr"
        cert = work / f"{name}.pem"
        ext = work / f"{name}.ext"
        ext.write_text(
            "subjectAltName=DNS:sealforge.test\n"
            "extendedKeyUsage=serverAuth\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n",
            encoding="ascii")
        _run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
              "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(csr)])
        _run(["openssl", "x509", "-req", "-in", str(csr), "-CA",
              str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial",
              "-days", "30", "-sha256", "-extfile", str(ext),
              "-out", str(cert)])
        # The helper rejects group/world-writable key material
        os.chmod(key, 0o600)
        os.chmod(cert, 0o644)
        return key, cert

    def _tls_main_with_args(self, deploy_dir, args):
        """Call tls.main with --project-name and --source for fixture."""
        return tls.main([
            "--dir", str(deploy_dir),
            "--project-name", _PROJECT,
            "--source", "local",
            "--https-port", str(self.host_port)] + args)

    def test_negative_no_tls_store_fails(self):
        """With no TLS store, docker compose up nginx must fail."""
        compose_file = self.deploy / "docker-compose.yml"
        self._write_compose(self.deploy, self._image, self.host_port,
                            compose_file)
        self._setup_fixture(self.deploy)

        # Do NOT initialize TLS — leave tls/active missing
        result = self._start(self.deploy, compose_file, self.host_port)
        self.assertNotEqual(0, result.returncode,
                            "docker compose up should fail without tls/active")
        stderr = result.stderr.decode()
        self.assertTrue(
            "tls/active" in stderr or "sealforge-tls" in stderr or
            "no such file" in stderr or "not found" in stderr or
            "volume" in stderr or "bind" in stderr,
            f"Expected error about missing tls/active, got: {stderr}")

    def test_runtime_smoke_with_self_signed(self):
        """Generate self-signed cert, start stack, verify TLS."""
        compose_file = self.deploy / "docker-compose.yml"
        self._write_compose(self.deploy, self._image, self.host_port,
                            compose_file)
        self._setup_fixture(self.deploy)

        # Initialize with self-signed cert (uses --project-name/--source)
        code = self._tls_main_with_args(self.deploy,
                                        ["--public-url",
                                         "https://sealforge.test",
                                         "init"])
        self.assertEqual(0, code, "TLS init must succeed")
        self.assertTrue((self.deploy / "tls" / "active").exists())

        # Start the stack
        result = self._start(self.deploy, compose_file, self.host_port)
        self.assertEqual(0, result.returncode, result.stderr.decode())

        # Give nginx time to start
        time.sleep(2)

        # Verify TLS
        self._tls_verify(self.host_port)
        self._tls_verify_health(self.host_port)

    def test_rotation_with_ca_issued_certificates(self):
        """Generate CA and leaf certs, import, verify rotation."""
        compose_file = self.deploy / "docker-compose.yml"
        self._write_compose(self.deploy, self._image, self.host_port,
                            compose_file)
        self._setup_fixture(self.deploy)

        # Initialize with self-signed first
        code = self._tls_main_with_args(self.deploy,
                                        ["--public-url",
                                         "https://sealforge.test",
                                         "init"])
        self.assertEqual(0, code)

        # Start the stack
        result = self._start(self.deploy, compose_file, self.host_port)
        self.assertEqual(0, result.returncode, result.stderr.decode())

        time.sleep(2)

        # Record initial upstream container
        env = _scrub_env()
        ps_result = _run(["docker", "compose", "--project-directory",
                          str(self.deploy), "-p", _PROJECT,
                          "-f", str(compose_file), "ps", "-q",
                          "sealforge-web"], timeout=30, env=env)
        initial_web_id = ps_result.stdout.decode().strip().split("\n")[0].strip()

        # Generate throwaway CA and leaf A
        work = Path(self.tmpdir) / "rotation"
        work.mkdir()
        ca_key, ca_cert = self._generate_ca(work)
        leaf_a_key, leaf_a_cert = self._generate_leaf(work, "leaf-a",
                                                        ca_key, ca_cert)

        # Import CA with leaf A (uses --project-name/--source/--https-port)
        code = self._tls_main_with_args(self.deploy, [
            "--public-url", "https://sealforge.test",
            "--https-port", str(self.host_port),
            "import", "--cert", str(leaf_a_cert),
            "--key", str(leaf_a_key), "--ca", str(ca_cert)])
        self.assertEqual(0, code, "CA import must succeed")

        # Give nginx time to reload
        time.sleep(2)

        # Verify leaf A is presented
        self._tls_verify(self.host_port)
        fp_a = fingerprint(self.deploy / "tls" / "active" / "fullchain.pem")

        # Generate leaf B
        leaf_b_key, leaf_b_cert = self._generate_leaf(work, "leaf-b",
                                                        ca_key, ca_cert)

        # Import leaf B (uses --project-name/--source/--https-port)
        code = self._tls_main_with_args(self.deploy, [
            "--public-url", "https://sealforge.test",
            "--https-port", str(self.host_port),
            "import", "--cert", str(leaf_b_cert),
            "--key", str(leaf_b_key), "--ca", str(ca_cert)])
        self.assertEqual(0, code)

        # Upstream container ID must be unchanged
        ps_result = _run(["docker", "compose", "--project-directory",
                          str(self.deploy), "-p", _PROJECT,
                          "-f", str(compose_file), "ps", "-q",
                          "sealforge-web"], timeout=30, env=env)
        new_web_id = ps_result.stdout.decode().strip().split("\n")[0].strip()
        self.assertEqual(initial_web_id, new_web_id,
                         "sealforge-web container ID must be unchanged "
                         "after rotation")

        # Verify leaf B is presented
        time.sleep(2)
        self._tls_verify(self.host_port)
        fp_b = fingerprint(self.deploy / "tls" / "active" / "fullchain.pem")
        self.assertNotEqual(fp_a, fp_b,
                            "Leaf fingerprints must differ after rotation")

    def test_forced_failure_restores_previous(self):
        """Corrupt candidate key during import; helper must restore.

        Flow: self-signed init → import A (success) → import B (success)
        → record B fp → patch tls._start to corrupt active/key.pem on
        first call → import C (must fail) → assert active == B fp →
        second start must be clean.
        """
        compose_file = self.deploy / "docker-compose.yml"
        self._write_compose(self.deploy, self._image, self.host_port,
                            compose_file)
        self._setup_fixture(self.deploy)

        # Initialize with self-signed (uses --project-name/--source)
        code = self._tls_main_with_args(self.deploy,
                                        ["--public-url",
                                         "https://sealforge.test",
                                         "init"])
        self.assertEqual(0, code)

        # Start the stack so nginx can resolve the sealforge-web upstream
        result = self._start(self.deploy, compose_file, self.host_port)
        self.assertEqual(0, result.returncode, result.stderr.decode())
        time.sleep(2)

        # Generate CA and leaf A, import it (uses --project-name/--source)
        work = Path(self.tmpdir) / "failtest"
        work.mkdir()
        ca_key, ca_cert = self._generate_ca(work)
        leaf_a_key, leaf_a_cert = self._generate_leaf(work, "leaf-a",
                                                        ca_key, ca_cert)

        code = self._tls_main_with_args(self.deploy, [
            "--public-url", "https://sealforge.test",
            "import", "--cert", str(leaf_a_cert),
            "--key", str(leaf_a_key), "--ca", str(ca_cert)])
        self.assertEqual(0, code, "leaf A import must succeed")

        # Generate leaf B, import it (uses --project-name/--source)
        leaf_b_key, leaf_b_cert = self._generate_leaf(work, "leaf-b",
                                                        ca_key, ca_cert)

        code = self._tls_main_with_args(self.deploy, [
            "--public-url", "https://sealforge.test",
            "import", "--cert", str(leaf_b_cert),
            "--key", str(leaf_b_key), "--ca", str(ca_cert)])
        self.assertEqual(0, code, "leaf B import must succeed")

        # Record the active fingerprint (leaf B)
        before_fp = fingerprint(
            self.deploy / "tls" / "active" / "fullchain.pem")

        # Patch tls._start: first invocation corrupts the active key
        real_tls_start = tls._start
        corruption_done = [False]

        def wrap(settings):
            if not corruption_done[0]:
                corruption_done[0] = True
                (settings.active / "key.pem").write_bytes(b"bad")
            return real_tls_start(settings)

        # Import leaf C under the patch — must fail and restore B
        leaf_c_key, leaf_c_cert = self._generate_leaf(work, "leaf-c",
                                                        ca_key, ca_cert)
        with unittest.mock.patch.object(tls, "_start", wrap):
            code = self._tls_main_with_args(self.deploy, [
                "--public-url", "https://sealforge.test",
                "import", "--cert", str(leaf_c_cert),
                "--key", str(leaf_c_key), "--ca", str(ca_cert)])
        self.assertTrue(corruption_done[0],
                        "patched tls._start was not exercised")
        self.assertNotEqual(0, code,
                            "import must fail with corrupted candidate key")

        # Active should still be leaf B (the previous pair was restored)
        after_fp = fingerprint(
            self.deploy / "tls" / "active" / "fullchain.pem")
        self.assertEqual(before_fp, after_fp,
                         "Active certificate should be restored to previous "
                         "after failure")

        # Second start must be clean
        result = self._start(self.deploy, compose_file, self.host_port)
        self.assertEqual(0, result.returncode, result.stderr.decode())


if __name__ == "__main__":
    check_prereqs()
    unittest.main(verbosity=2)
