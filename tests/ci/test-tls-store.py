#!/usr/bin/env python3
"""Offline fixture tests for the host TLS certificate store helper.

Root-only checks, Docker and the live proxy probe are replaced in this test
process only; the product has no bypass switch.  Certificates are generated
with the host openssl.
"""

import contextlib
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "sealforge_tls", ROOT / "deploy" / "scripts" / "sealforge-tls.py")
tls = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tls)


def openssl(*args, **kwargs):
    return subprocess.run(["openssl"] + [str(item) for item in args], check=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, **kwargs)


def fingerprint(data):
    if b"-----BEGIN CERTIFICATE-----" in data:
        data = data.split(b"-----END CERTIFICATE-----")[0] + b"-----END CERTIFICATE-----"
    der = ssl.PEM_cert_to_DER_cert(data.decode("ascii"))
    return hashlib.sha256(der).hexdigest().upper()


class Certificate:
    def __init__(self, key, cert, csr=None):
        self.key, self.cert, self.csr = Path(key), Path(cert), Path(csr) if csr else None


class StoreTests(unittest.TestCase):
    def write_env(self, directory, text, encoding="ascii"):
        path = Path(directory) / ".env"
        path.write_text(text, encoding=encoding)
        os.chmod(path, 0o600)
        return path

    def lock_modes(self, certificate):
        os.chmod(certificate.key, 0o600)
        if certificate.cert.exists():
            os.chmod(certificate.cert, 0o644)
        return certificate

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.deployment = self.deployment_dir("deploy")
        self.ca = self.make_ca()
        self.probe = Mock(return_value=None)
        self.stop = Mock()
        self.start = Mock()
        patches = [patch.object(tls, "require_root", lambda: None),
                   patch.object(tls, "_recipe", lambda settings: None),
                   patch.object(tls, "_stop", self.stop),
                   patch.object(tls, "_start", self.start),
                   patch.object(tls, "_probe", self.probe)]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def deployment_dir(self, name):
        directory = self.work / name
        directory.mkdir()
        self.write_env(directory, "SEALFORGE_PUBLIC_URL=https://sealforge.test\n")
        return directory

    def run_cli(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = tls.main([str(item) for item in args])
        return code, stdout.getvalue(), stderr.getvalue()

    def make_ca(self, name="root"):
        key, cert = self.work / f"{name}.key", self.work / f"{name}.pem"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
                "-subj", f"/CN={name}", "-keyout", key, "-out", cert,
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        return self.lock_modes(Certificate(key, cert))

    def issue(self, name, san="DNS:sealforge.test", ca=None, eku="serverAuth",
              days="30", extensions=None):
        ca = ca or self.ca
        key, csr = self.work / f"{name}.key", self.work / f"{name}.csr"
        cert, ext = self.work / f"{name}.pem", self.work / f"{name}.ext"
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", f"/CN={name}", "-keyout", key, "-out", csr)
        ext.write_text((extensions if extensions is not None else (
            f"subjectAltName={san}\nextendedKeyUsage={eku}\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n")), encoding="ascii")
        openssl("x509", "-req", "-in", csr, "-CA", ca.cert, "-CAkey", ca.key,
                "-CAcreateserial", "-days", days, "-sha256", "-extfile", ext, "-out", cert)
        return self.lock_modes(Certificate(key, cert, csr))

    def expired(self, name):
        ca_dir = self.work / "ca-db"
        (ca_dir / "newcerts").mkdir(parents=True, exist_ok=True)
        (ca_dir / "index.txt").write_text("", encoding="ascii")
        (ca_dir / "serial").write_text("01\n", encoding="ascii")
        key, csr = self.work / f"{name}.key", self.work / f"{name}.csr"
        cert, ext, conf = (self.work / f"{name}.pem", self.work / f"{name}.ext",
                           self.work / f"{name}.cnf")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", f"/CN={name}", "-keyout", key, "-out", csr)
        ext.write_text("[v3]\nsubjectAltName=DNS:sealforge.test\n"
                       "extendedKeyUsage=serverAuth\n"
                       "basicConstraints=critical,CA:FALSE\n"
                       "keyUsage=critical,digitalSignature,keyEncipherment\n",
                       encoding="ascii")
        conf.write_text(
            f"[ca]\ndefault_ca = d\n[d]\ndir = {ca_dir}\n"
            f"database = $dir/index.txt\nnew_certs_dir = $dir/newcerts\n"
            f"serial = $dir/serial\ndefault_md = sha256\ndefault_days = 1\n"
            f"certificate = {self.ca.cert}\nprivate_key = {self.ca.key}\npolicy = p\n"
            "[p]\ncommonName = supplied\n", encoding="ascii")
        openssl("ca", "-batch", "-config", conf, "-in", csr, "-out", cert,
                "-startdate", "20200101000000Z", "-enddate", "20200102000000Z",
                "-extfile", ext, "-extensions", "v3", "-notext")
        return self.lock_modes(Certificate(key, cert))

    def init(self, *extra, directory=None):
        deployment = Path(directory or self.deployment)
        code, out, err = self.run_cli("--dir", deployment, *extra, "init")
        self.assertEqual(0, code, err)
        return deployment / "tls"

    def active(self, directory=None):
        return Path(directory or self.deployment) / "tls" / "active"

    def active_fingerprint(self, directory=None):
        return fingerprint((self.active(directory) / "fullchain.pem").read_bytes())

    def assert_private_store(self, root):
        self.assertEqual(0o700, root.stat().st_mode & 0o777)
        self.assertEqual(0o700, (root / "active").stat().st_mode & 0o777)
        self.assertEqual(0o600, (root / "active" / "key.pem").stat().st_mode & 0o777)
        self.assertEqual(0o600, (root / ".lock").stat().st_mode & 0o777)

    def test_init_generates_one_private_identity_and_refuses_a_second(self):
        root = self.init("--public-url", "https://sealforge.test", "--upload-mib", "100")
        self.assertEqual(
            "server_name sealforge.test;\nclient_max_body_size 105m;\n",
            (root / "active" / "instance.conf").read_text(encoding="ascii"))
        self.assert_private_store(root)
        san = openssl("x509", "-in", root / "active" / "fullchain.pem",
                      "-noout", "-ext", "subjectAltName").stdout
        self.assertIn(b"DNS:sealforge.test", san)
        first = self.active_fingerprint()
        code, out, err = self.run_cli("--dir", self.deployment, "init")
        self.assertNotEqual(0, code)
        self.assertIn("already initialized", err)
        self.assertEqual(first, self.active_fingerprint())
        code, out, err = self.run_cli("--dir", self.deployment, "status")
        self.assertEqual(0, code, err)
        self.assertIn("State: initialized", out)
        self.assertIn(first, out)

    def test_init_requires_a_complete_pair_and_never_generates_after_rejection(self):
        code, out, err = self.run_cli(
            "--dir", self.deployment, "init", "--cert", self.ca.cert)
        self.assertNotEqual(0, code)
        self.assertIn("both --cert and --key", err)
        self.assertFalse(self.active().exists())
        leaf = self.issue("leaf")
        code, out, err = self.run_cli(
            "--dir", self.deployment, "init", "--cert", leaf.cert,
            "--key", self.work / "missing.key")
        self.assertNotEqual(0, code)
        self.assertFalse(self.active().exists())
        code, out, err = self.run_cli(
            "--dir", self.deployment, "init", "--cert", leaf.cert, "--key", self.ca.key)
        self.assertNotEqual(0, code)
        self.assertFalse(self.active().exists())

    def test_env_values_are_literal_and_flags_override_them(self):
        marker = self.work / "shell-should-not-run"
        self.write_env(self.deployment,
            "SEALFORGE_PUBLIC_URL='https://env.sealforge.test'\n"
            "SEALFORGE_HTTPS_PORT=8443\nSEALFORGE_MAX_UPLOAD_SIZE=2048\n"
            f"IGNORED=$(touch {marker})\n", encoding="utf-8")
        root = self.init()
        self.assertEqual(
            "server_name env.sealforge.test;\nclient_max_body_size 2053m;\n",
            (root / "active" / "instance.conf").read_text(encoding="ascii"))
        self.assertFalse(marker.exists())
        code, out, err = self.run_cli("--dir", self.deployment, "validate")
        self.assertEqual(0, code, err)
        self.assertIn("https://env.sealforge.test", out)
        self.assertIn("8443", out)
        other = self.work / "override"
        other.mkdir()
        self.write_env(other,
            "SEALFORGE_PUBLIC_URL=https://env.sealforge.test\n"
            "SEALFORGE_MAX_UPLOAD_SIZE=2048\n")
        root = self.init("--public-url", "https://flag.sealforge.test",
                         "--upload-mib", "10", directory=other)
        self.assertEqual(
            "server_name flag.sealforge.test;\nclient_max_body_size 15m;\n",
            (root / "active" / "instance.conf").read_text(encoding="ascii"))

    def test_rejects_unsafe_or_ambiguous_public_origins(self):
        for origin in ("http://sealforge.test", "https://user:pass@sealforge.test",
                       "https://sealforge.test/prefix", "https://sealforge.test?q=1",
                       "https://sealforge.test#frag", "https://2001:db8::1",
                       "https://sealforge.test:0", "https://sealforge.test:65536",
                       "https://sealforge.test:", "https://", " https://sealforge.test",
                       "https://sealforge.test ", "https://sealforge.test\\evil"):
            with self.subTest(origin=origin):
                code, out, err = self.run_cli(
                    "--dir", self.deployment, "--public-url", origin, "validate")
                self.assertNotEqual(0, code)

    def test_validate_candidate_trust_san_expiry_and_anchor(self):
        leaf = self.issue("leaf")
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://sealforge.test",
            "validate", "--cert", leaf.cert, "--key", leaf.key, "--ca", self.ca.cert)
        self.assertEqual(0, code, err)
        self.assertIn(fingerprint(leaf.cert.read_bytes()), out)
        self.assertIn("private CA", out)
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://other.test",
            "validate", "--cert", leaf.cert, "--key", leaf.key, "--ca", self.ca.cert)
        self.assertNotEqual(0, code)
        self.assertIn("subjectAltName", err)
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://sealforge.test",
            "validate", "--cert", leaf.cert, "--key", self.ca.key, "--ca", self.ca.cert)
        self.assertNotEqual(0, code)
        self.assertIn("do not match", err)
        cn_only = self.issue("cn-only", extensions=(
            "subjectAltName=DNS:other.test\nextendedKeyUsage=serverAuth\n"
            "basicConstraints=critical,CA:FALSE\n"))
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://sealforge.test",
            "validate", "--cert", cn_only.cert, "--key", cn_only.key, "--ca", self.ca.cert)
        self.assertNotEqual(0, code)
        self.assertIn("subjectAltName", err)
        client = self.issue("client", eku="clientAuth")
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://sealforge.test",
            "validate", "--cert", client.cert, "--key", client.key, "--ca", self.ca.cert)
        self.assertNotEqual(0, code)
        self.assertIn("supplied CA", err)
        unordered = self.work / "unordered.pem"
        unordered.write_bytes(self.ca.cert.read_bytes() + leaf.cert.read_bytes())
        os.chmod(unordered, 0o644)
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://sealforge.test",
            "validate", "--cert", unordered, "--key", leaf.key, "--ca", self.ca.cert)
        self.assertNotEqual(0, code)
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://sealforge.test",
            "validate", "--cert", leaf.cert, "--key", leaf.key)
        self.assertNotEqual(0, code)
        self.assertIn("system anchors", err)
        other_ca = self.make_ca("other-root")
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://sealforge.test",
            "validate", "--cert", leaf.cert, "--key", leaf.key, "--ca", other_ca.cert)
        self.assertNotEqual(0, code)
        self.assertIn("supplied CA", err)
        old = self.expired("expired")
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://sealforge.test",
            "validate", "--cert", old.cert, "--key", old.key, "--ca", self.ca.cert)
        self.assertNotEqual(0, code)
        self.assertIn("supplied CA", err)

    def test_import_repairs_a_damaged_active_pair_and_ignores_invalid_previous(self):
        root = self.init("--public-url", "https://sealforge.test")
        (root / "active" / "key.pem").unlink()
        (root / "active" / "instance.conf").unlink()
        first = self.issue("first")
        code, out, err = self.run_cli(
            "--dir", self.deployment, "import", "--cert", first.cert,
            "--key", first.key, "--ca", self.ca.cert)
        self.assertEqual(0, code, err)
        self.assertEqual(fingerprint(first.cert.read_bytes()), self.active_fingerprint())
        (root / "previous" / "fullchain.pem").write_bytes(b"not a certificate")
        (root / "previous" / "key.pem").write_bytes(b"not a key")
        os.chmod(root / "previous" / "fullchain.pem", 0o644)
        os.chmod(root / "previous" / "key.pem", 0o600)
        for name in ("second", "third"):
            leaf = self.issue(name)
            code, out, err = self.run_cli(
                "--dir", self.deployment, "import", "--cert", leaf.cert,
                "--key", leaf.key, "--ca", self.ca.cert)
            self.assertEqual(0, code, err)
            self.assertEqual(fingerprint(leaf.cert.read_bytes()), self.active_fingerprint())

    def test_prepare_accepts_a_restore_style_store_without_instance_conf(self):
        root = self.init("--public-url", "https://sealforge.test")
        (root / "active" / "instance.conf").unlink()
        code, out, err = self.run_cli("--dir", self.deployment, "prepare", "--check")
        self.assertEqual(0, code, err)
        self.assertFalse((root / "active" / "instance.conf").exists())
        code, out, err = self.run_cli("--dir", self.deployment, "prepare")
        self.assertEqual(0, code, err)
        self.assertEqual(
            "server_name sealforge.test;\nclient_max_body_size 1029m;\n",
            (root / "active" / "instance.conf").read_text(encoding="ascii"))
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://other.test",
            "prepare", "--check")
        self.assertNotEqual(0, code)

    def test_prepare_rejects_unsafe_modes_links_and_hard_links(self):
        root = self.init("--public-url", "https://sealforge.test")
        os.chmod(root / "active", 0o755)
        code, out, err = self.run_cli("--dir", self.deployment, "prepare", "--check")
        self.assertNotEqual(0, code)
        self.assertIn("private", err)
        os.chmod(root / "active", 0o700)
        key = root / "active" / "key.pem"
        key.unlink()
        key.symlink_to(self.ca.cert)
        code, out, err = self.run_cli("--dir", self.deployment, "prepare", "--check")
        self.assertNotEqual(0, code)
        key.unlink()
        original = self.work / "original.key"
        original.write_bytes(self.ca.key.read_bytes())
        os.chmod(original, 0o600)
        os.link(original, key)
        code, out, err = self.run_cli("--dir", self.deployment, "prepare", "--check")
        self.assertNotEqual(0, code)
        self.assertIn("trusted regular file", err)
        key.unlink()

    def test_csr_round_trip_keeps_pending_on_failure_and_can_roll_back(self):
        root = self.init("--public-url", "https://sealforge.test")
        before = self.issue("before")
        code, out, err = self.run_cli(
            "--dir", self.deployment, "import", "--cert", before.cert,
            "--key", before.key, "--ca", self.ca.cert)
        self.assertEqual(0, code, err)
        previous = self.active_fingerprint()
        code, out, err = self.run_cli("--dir", self.deployment, "csr")
        self.assertEqual(0, code, err)
        self.assertIn("BEGIN CERTIFICATE REQUEST", out)
        key, csr = root / "pending" / "key.pem", root / "pending" / "request.csr"
        self.assertEqual(0o600, key.stat().st_mode & 0o777)
        first = out
        code, out, err = self.run_cli("--dir", self.deployment, "csr")
        self.assertEqual(0, code, err)
        self.assertNotEqual(first, out)
        self.assertIn(b"DNS:sealforge.test", openssl(
            "req", "-in", csr, "-noout", "-text").stdout)
        response = self.work / "response.pem"
        ext = self.work / "response.ext"
        ext.write_text("subjectAltName=DNS:sealforge.test\n"
                       "extendedKeyUsage=serverAuth\n"
                       "basicConstraints=critical,CA:FALSE\n"
                       "keyUsage=critical,digitalSignature,keyEncipherment\n",
                       encoding="ascii")
        openssl("x509", "-req", "-in", csr, "-CA", self.ca.cert, "-CAkey", self.ca.key,
                "-CAcreateserial", "-days", "30", "-sha256", "-extfile", ext, "-out", response)
        os.chmod(response, 0o644)
        other = self.issue("other")
        code, out, err = self.run_cli(
            "--dir", self.deployment, "install-response", "--cert", other.cert,
            "--ca", self.ca.cert)
        self.assertNotEqual(0, code)
        self.assertTrue(key.exists() and csr.exists())
        code, out, err = self.run_cli(
            "--dir", self.deployment, "install-response", "--cert", response,
            "--ca", self.ca.cert)
        self.assertEqual(0, code, err)
        self.assertEqual(fingerprint(response.read_bytes()), self.active_fingerprint())
        self.assertFalse(key.exists() or csr.exists())
        code, out, err = self.run_cli("--dir", self.deployment, "rollback")
        self.assertEqual(0, code, err)
        self.assertEqual(previous, self.active_fingerprint())
        code, out, err = self.run_cli("--dir", self.deployment, "rollback")
        self.assertNotEqual(0, code)

    def test_failed_candidate_probe_restores_the_previous_pair_and_fails(self):
        root = self.init("--public-url", "https://sealforge.test")
        generated = self.active_fingerprint()
        leaf = self.issue("new")
        self.probe.side_effect = [tls.TlsError("candidate rejected"), None]
        code, out, err = self.run_cli(
            "--dir", self.deployment, "import", "--cert", leaf.cert,
            "--key", leaf.key, "--ca", self.ca.cert)
        self.assertNotEqual(0, code)
        self.assertIn("previous certificate was restored and verified", err)
        self.assertEqual(generated, self.active_fingerprint())
        self.assertFalse((root / "previous").exists())

    def test_rollback_failure_stops_nginx_and_returns_failure(self):
        root = self.init("--public-url", "https://sealforge.test")
        for name in ("first", "second"):
            leaf = self.issue(name)
            code, out, err = self.run_cli(
                "--dir", self.deployment, "import", "--cert", leaf.cert,
                "--key", leaf.key, "--ca", self.ca.cert)
            self.assertEqual(0, code, err)
        current = self.active_fingerprint()
        self.probe.side_effect = tls.TlsError("endpoint rejected")
        code, out, err = self.run_cli("--dir", self.deployment, "rollback")
        self.assertNotEqual(0, code)
        self.assertIn("nginx was stopped", err)
        self.assertEqual(current, self.active_fingerprint())
        self.assertTrue((root / "previous").exists())

    def test_rollback_probe_failure_restores_and_verifies_the_original_pair(self):
        root = self.init("--public-url", "https://sealforge.test")
        original = self.active_fingerprint()
        leaf = self.issue("replacement")
        code, out, err = self.run_cli(
            "--dir", self.deployment, "import", "--cert", leaf.cert,
            "--key", leaf.key, "--ca", self.ca.cert)
        self.assertEqual(0, code, err)
        current = self.active_fingerprint()
        self.start.reset_mock()
        self.probe.reset_mock()
        self.probe.side_effect = [tls.TlsError("rollback candidate rejected"), None]
        code, out, err = self.run_cli("--dir", self.deployment, "rollback")
        self.assertNotEqual(0, code)
        self.assertIn("original certificate was restored and verified", err)
        self.assertEqual(current, self.active_fingerprint())
        self.assertEqual(original, fingerprint(
            (root / "previous" / "fullchain.pem").read_bytes()))
        self.assertEqual(2, self.start.call_count)
        self.assertEqual(2, self.probe.call_count)
        self.assertEqual("self-signed", self.probe.call_args_list[0].args[3])
        self.assertEqual("private CA", self.probe.call_args_list[1].args[3])
        self.assertEqual(ssl.PEM_cert_to_DER_cert(
            (root / "active" / "fullchain.pem").read_text(encoding="ascii")),
            self.probe.call_args_list[1].args[2])

    def test_rollback_renders_config_before_starting_for_previous_with_or_without_it(self):
        expected = "server_name sealforge.test;\nclient_max_body_size 1029m;\n"
        for label, keep in (("with-config", True), ("without-config", False)):
            with self.subTest(label):
                deployment = self.deployment_dir(label)
                root = self.init(directory=deployment)
                for name in ("first", "second"):
                    leaf = self.issue(f"{label}-{name}")
                    code, out, err = self.run_cli(
                        "--dir", deployment, "import", "--cert", leaf.cert,
                        "--key", leaf.key, "--ca", self.ca.cert)
                    self.assertEqual(0, code, err)
                previous_conf = root / "previous" / "instance.conf"
                if keep:
                    previous_conf.write_text(
                        "server_name stale.test;\nclient_max_body_size 1m;\n",
                        encoding="ascii")
                else:
                    previous_conf.unlink()
                calls = []
                def start(settings):
                    conf = settings.active / "instance.conf"
                    self.assertTrue(conf.is_file())
                    calls.append(conf.read_text(encoding="ascii"))
                with patch.object(tls, "_start", start):
                    code, out, err = self.run_cli("--dir", deployment, "rollback")
                self.assertEqual(0, code, err)
                self.assertEqual([expected], calls)
                self.assertEqual(expected, (root / "active" / "instance.conf").read_text(
                    encoding="ascii"))

    def test_expired_active_certificate_is_reported_and_does_not_block_csr(self):
        root = self.init()
        expired = self.expired("expired-leaf")
        (root / "active" / "fullchain.pem").write_bytes(expired.cert.read_bytes())
        (root / "active" / "key.pem").write_bytes(expired.key.read_bytes())
        os.chmod(root / "active" / "fullchain.pem", 0o644)
        os.chmod(root / "active" / "key.pem", 0o600)
        code, out, err = self.run_cli("--dir", self.deployment, "status")
        self.assertEqual(0, code, err)
        self.assertIn("Expires:", out)
        self.assertIn("(expired)", out)
        code, out, err = self.run_cli("--dir", self.deployment, "csr")
        self.assertEqual(0, code, err)
        self.assertIn("BEGIN CERTIFICATE REQUEST", out)
        self.assertTrue((root / "pending" / "key.pem").is_file())

    def test_candidate_rename_failure_preserves_and_restarts_the_active_pair(self):
        root = self.init()
        original = self.active_fingerprint()
        leaf = self.issue("candidate")
        real_rename = os.rename
        def rename(source, destination):
            if Path(destination) == root / "active" and Path(source).name.startswith(".stage-"):
                raise tls.TlsError("simulated rename failure")
            real_rename(source, destination)
        self.start.reset_mock()
        with patch.object(tls, "_rename", rename):
            code, out, err = self.run_cli(
                "--dir", self.deployment, "import", "--cert", leaf.cert,
                "--key", leaf.key, "--ca", self.ca.cert)
        self.assertNotEqual(0, code)
        self.assertIn("former certificate remains active and verified", err)
        self.assertEqual(original, self.active_fingerprint())
        self.start.assert_called()

    def test_rollback_stop_failure_preserves_both_pairs_without_claiming_stopped(self):
        root = self.init()
        for name in ("first", "second"):
            leaf = self.issue(name)
            code, out, err = self.run_cli(
                "--dir", self.deployment, "import", "--cert", leaf.cert,
                "--key", leaf.key, "--ca", self.ca.cert)
            self.assertEqual(0, code, err)
        current = self.active_fingerprint()
        previous = fingerprint((root / "previous" / "fullchain.pem").read_bytes())
        self.stop.side_effect = [None, tls.TlsError("stop failed")]
        self.probe.side_effect = tls.TlsError("endpoint rejected")
        code, out, err = self.run_cli("--dir", self.deployment, "rollback")
        self.assertNotEqual(0, code)
        self.assertIn("nginx may still be running", err)
        self.assertNotIn("nginx was stopped", err)
        self.assertEqual(current, self.active_fingerprint())
        self.assertEqual(previous, fingerprint((root / "previous" / "fullchain.pem").read_bytes()))

    def test_validate_without_dir_does_not_inspect_the_current_deployment(self):
        code, out, err = self.run_cli("--public-url", "https://sealforge.test", "validate")
        self.assertEqual(0, code, err)
        self.assertIn("not inspected", out)
        self.assertIn("TLS settings valid.", out)
        leaf = self.issue("standalone")
        code, out, err = self.run_cli(
            "--public-url", "https://sealforge.test", "validate",
            "--cert", leaf.cert, "--key", leaf.key, "--ca", self.ca.cert)
        self.assertEqual(0, code, err)
        self.assertIn("TLS candidate valid.", out)

    def test_filesystem_root_is_refused_as_a_write_target(self):
        code, out, err = self.run_cli("--dir", "/", "init")
        self.assertNotEqual(0, code)
        self.assertIn("filesystem root", err)

    def test_tls_overlap_and_ambiguous_deployment_paths_are_rejected(self):
        self.write_env(self.deployment,
                       "SEALFORGE_PUBLIC_URL=https://sealforge.test\nPKCS11_DIR=tls/active\n")
        code, out, err = self.run_cli("--dir", self.deployment, "validate")
        self.assertNotEqual(0, code)
        self.assertIn("overlap", err)
        link = self.work / "linked-active"
        link.symlink_to(self.deployment / "tls" / "active")
        self.write_env(self.deployment,
                       f"SEALFORGE_PUBLIC_URL=https://sealforge.test\nPKCS11_DIR={link}\n")
        code, out, err = self.run_cli("--dir", self.deployment, "validate")
        self.assertNotEqual(0, code)
        self.assertIn("overlap", err)
        self.write_env(self.deployment, "SEALFORGE_PUBLIC_URL=https://sealforge.test\n"
                                        "TRUST_DIR=${SEALFORGE_DATA}/trust\n")
        code, out, err = self.run_cli("--dir", self.deployment, "validate")
        self.assertNotEqual(0, code)
        self.assertIn("ambiguous", err)

    def test_docker_environment_drops_recipe_overrides_and_forces_the_local_socket(self):
        extra = {"SEALFORGE_PUBLIC_URL": "https://evil.test", "PKCS11_DIR": "/override",
                 "TRUST_DIR": "/override-trust", "POSTGRES_PASSWORD": "leak",
                 "DB_HOST": "evil-db", "COMPOSE_FILE": "evil.yml",
                 "DOCKER_HOST": "tcp://evil:2376", "DOCKER_TLS_VERIFY": "1",
                 "DOCKER_CONTEXT": "remote", "PATH": "/usr/bin"}
        with patch.dict(tls.os.environ, extra, clear=True):
            env = tls._docker_env()
        self.assertEqual("unix:///var/run/docker.sock", env["DOCKER_HOST"])
        self.assertEqual("/usr/bin", env["PATH"])
        for key in ("SEALFORGE_PUBLIC_URL", "PKCS11_DIR", "TRUST_DIR", "POSTGRES_PASSWORD",
                    "DB_HOST", "COMPOSE_FILE", "DOCKER_TLS_VERIFY", "DOCKER_CONTEXT"):
            self.assertNotIn(key, env)

    def test_compose_file_must_be_a_regular_non_symlink_file(self):
        compose = self.deployment / "docker-compose.yml"
        compose.symlink_to(self.ca.cert)
        with self.assertRaises(tls.TlsError):
            tls._compose_file(compose)

    def test_compose_file_rejects_group_or_other_write_modes(self):
        compose = self.deployment / "docker-compose.yml"
        compose.write_bytes(b"services: {}\n")
        os.chmod(compose, 0o644)
        tls._compose_file(compose)
        for mode in (0o664, 0o646):
            with self.subTest(mode=f"{mode:04o}"):
                os.chmod(compose, mode)
                with self.assertRaisesRegex(tls.TlsError, "unsafe permissions"):
                    tls._compose_file(compose)

    def test_ipv4_and_bracketed_ipv6_public_hosts(self):
        for index, (origin, server_name) in enumerate((
                ("https://10.20.30.40", "10.20.30.40"),
                ("https://[2001:db8::10]", "[2001:db8::10]"),
                ("https://[2001:db8::10]:8443/", "[2001:db8::10]"))):
            with self.subTest(origin=origin):
                deployment = self.work / f"ip-{index}"
                deployment.mkdir()
                root = self.init("--public-url", origin, "--https-port", "8443",
                                 directory=deployment)
                self.assertEqual(
                    f"server_name {server_name};\nclient_max_body_size 1029m;\n",
                    (root / "active" / "instance.conf").read_text(encoding="ascii"))
        leaf = self.issue("wrong-ip", san="IP:10.20.30.41")
        code, out, err = self.run_cli(
            "--dir", self.deployment, "--public-url", "https://10.20.30.40",
            "validate", "--cert", leaf.cert, "--key", leaf.key, "--ca", self.ca.cert)
        self.assertNotEqual(0, code)
        self.assertIn("subjectAltName", err)

    def test_probe_uses_saved_leaf_and_reports_health_separately(self):
        root = self.init("--public-url", "https://sealforge.test")
        leaf_der = ssl.PEM_cert_to_DER_cert(
            (root / "active" / "fullchain.pem").read_text(encoding="ascii"))
        self.probe.reset_mock()
        self.probe.return_value = "Degraded"
        code, out, err = self.run_cli("--dir", self.deployment, "probe", "--health")
        self.assertEqual(0, code, err)
        call = self.probe.call_args
        self.assertEqual("sealforge.test", call.args[1])
        self.assertEqual(leaf_der, call.args[2])
        self.assertEqual("self-signed", call.args[3])
        self.assertTrue(call.kwargs["health"])
        self.assertIn("TLS verified", out)
        self.assertIn("application health: Degraded", out)

    def test_probe_accepts_public_degraded_warning_status(self):
        self.assertTrue(tls.health_status_acceptable("Healthy"))
        self.assertTrue(tls.health_status_acceptable("Warning"))
        self.assertFalse(tls.health_status_acceptable("Unhealthy"))
        self.assertFalse(tls.health_status_acceptable("Unknown"))

    def test_status_never_prints_key_material(self):
        root = self.init("--public-url", "https://sealforge.test")
        key = (root / "active" / "key.pem").read_text(encoding="ascii")
        code, out, err = self.run_cli("--dir", self.deployment, "status")
        self.assertEqual(0, code, err)
        self.assertNotIn("BEGIN PRIVATE KEY", out)
        self.assertNotIn(key, out)

    def test_status_reports_recoverable_previous_pair_when_active_is_missing(self):
        root = self.init("--public-url", "https://sealforge.test")
        os.rename(root / "active", root / "previous")
        code, out, err = self.run_cli("--dir", self.deployment, "status")
        self.assertEqual(0, code, err)
        self.assertIn("Active pair: absent", out)
        self.assertIn("Recoverable: the active certificate is missing or damaged", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
