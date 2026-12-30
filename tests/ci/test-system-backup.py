#!/usr/bin/env python3
"""Exercise the archive and restore boundary without the SealForge database."""

import builtins
import contextlib
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import secrets
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("backup", ROOT / "tui/sealforge-backup.py")
backup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(backup)

ENV = (b"POSTGRES_USER=fixture\nPOSTGRES_PASSWORD=fixture-password\n"
       b"WORKER_DB_PASSWORD=fixture-worker\nPKCS11_DIR='/opt/fixture files'\n")
DUMP = b"PGDMP-synthetic-content"
CERT = b"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"
CA = b"-----BEGIN CERTIFICATE-----\nca fixture\n-----END CERTIFICATE-----\n"
KEY = b"-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----\n"


def make_manifest(compose):
    return {
        "format": backup.FORMAT, "postgres": 18, "arch": backup.platform.machine(), "project": "fixture",
        "usb": False, "source": "local",
        "compose": {name: hashlib.sha256(data).hexdigest() for name, data in compose.items()},
    }


def build_archive(directory, tls_source, manifest, compose, env=ENV, dump=DUMP, extra=None, missing=None, roots=None):
    entries = []
    for index, prefix in enumerate(sorted(roots or backup.bundle_roots())):
        if prefix == "host/tls":
            entries.extend(backup._collect_tls(tls_source, prefix))
            continue
        source = directory / f"src-{index}"
        source.mkdir()
        if prefix == "volumes/app-secrets":
            (source / "Worker__InternalApiSecret").write_bytes(b"synthetic")
            (source / "Worker__InternalApiSecret").chmod(0o400)
            # Format 1/2 archives keep the protector key in app-secrets.
            if manifest["format"] < backup.FORMAT:
                (source / "sealforge_protector_key").write_bytes(b"a" * 32)
                (source / "sealforge_protector_key").chmod(0o400)
        if prefix == "volumes/web-secrets":
            (source / "sealforge_protector_key").write_bytes(b"a" * 32)
            (source / "sealforge_protector_key").chmod(0o400)
        if prefix == "volumes/artifacts":
            (source / "job.bin").write_bytes(b"fixture artifact")
        if prefix == "volumes/pin-state":
            (source / "zeroized").write_bytes(b"fixture zeroization marker")
        entries.extend(backup.collect_tree(source, prefix, keep_owner=True))
    if extra:
        entries.append(extra)
    data = io.BytesIO()
    backup.write_archive(data, manifest, env, compose, io.BytesIO(dump),
                         [entry for entry in entries if entry[0].name != missing])
    data.seek(0)
    return data


class ArchiveFixture:
    def setUp(self):
        self.compose = {backup.COMPOSE: b"services: {}\n"}
        self.manifest = make_manifest(self.compose)
        self.env = ENV

    def make_tls(self, directory, name="tls-source", ca=True):
        root = directory / name
        active = root / "active"
        active.mkdir(parents=True)
        (active / "fullchain.pem").write_bytes(CERT)
        (active / "key.pem").write_bytes(KEY)
        if ca:
            (active / "ca.pem").write_bytes(CA)
        return root

    def archive_from(self, directory, tls_source, extra=None, missing=None, roots=None):
        return build_archive(directory, tls_source, self.manifest, self.compose,
                             extra=extra, missing=missing, roots=roots)

    def archive(self, directory, extra=None, missing=None):
        return self.archive_from(directory, self.make_tls(directory), extra, missing)

    def restore_roots(self, output):
        return {name: output / name.replace("/", "-") for name in backup.bundle_roots()}


class ArchiveTests(ArchiveFixture, unittest.TestCase):
    def test_legacy_format_one_archive_without_new_volumes_still_validates(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            manifest = {**self.manifest, "format": 1}
            archive = build_archive(
                directory, self.make_tls(directory), manifest, self.compose,
                roots=backup.bundle_roots(backup.VOLUMES_V1))

            parsed, _ = backup.read_archive(archive)

            self.assertEqual(1, parsed["format"])

    def test_format_two_archive_keeps_the_protector_key_in_app_secrets(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            manifest = {**self.manifest, "format": 2}
            archive = build_archive(
                directory, self.make_tls(directory), manifest, self.compose,
                roots=backup.bundle_roots(backup.VOLUMES_V2))

            roots = {
                name: directory / name.replace("/", "-")
                for name in backup.bundle_roots(backup.VOLUMES_V2)
            }
            parsed, _ = backup.read_archive(archive, roots.__getitem__)

            self.assertEqual(2, parsed["format"])
            self.assertEqual(
                b"a" * 32,
                (roots["volumes/app-secrets"] / "sealforge_protector_key").read_bytes())
            self.assertNotIn("volumes/web-secrets", roots)

    def test_format_two_archive_with_web_secrets_layout_is_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            manifest = {**self.manifest, "format": 2}
            archive = build_archive(
                directory, self.make_tls(directory), manifest, self.compose,
                roots=backup.bundle_roots((*backup.VOLUMES_V2, "web-secrets")))

            roots = {
                name: directory / name.replace("/", "-")
                for name in backup.bundle_roots((*backup.VOLUMES_V2, "web-secrets"))
            }
            parsed, _ = backup.read_archive(archive, roots.__getitem__)

            self.assertEqual(2, parsed["format"])
            self.assertEqual(
                b"a" * 32,
                (roots["volumes/web-secrets"] / "sealforge_protector_key").read_bytes())

    def test_legacy_format_one_archive_with_pin_state_is_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            manifest = {**self.manifest, "format": 1}
            archive = build_archive(
                directory, self.make_tls(directory), manifest, self.compose,
                roots=backup.bundle_roots((*backup.VOLUMES_V1, "pin-state")))

            roots = {
                name: directory / name.replace("/", "-")
                for name in backup.bundle_roots()
            }
            parsed, _ = backup.read_archive(archive, roots.__getitem__)

            self.assertEqual(1, parsed["format"])
            self.assertEqual(
                b"fixture zeroization marker",
                (roots["volumes/pin-state"] / "zeroized").read_bytes())

    def test_dump_free_space_is_rechecked_immediately_before_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            output = directory / "restore"
            output.mkdir()
            roots = self.restore_roots(output)

            with self.assertRaisesRegex(
                    backup.BackupError, "Not enough free space for the database dump"):
                backup.read_archive(
                    self.archive(directory), roots.__getitem__, io.BytesIO(),
                    dump_free_bytes=lambda: 0)

    def test_roundtrip_preserves_artifacts_keys_and_database_and_never_installs_compose_code(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            output = directory / "restore"
            output.mkdir()
            roots = self.restore_roots(output)
            dump = io.BytesIO()
            manifest, settings = backup.read_archive(self.archive(directory), roots.__getitem__, dump)
            self.assertEqual("fixture", manifest["project"])
            self.assertEqual("/opt/fixture files", settings["PKCS11_DIR"])
            self.assertEqual(DUMP, dump.getvalue())
            self.assertEqual(b"fixture artifact", (roots["volumes/artifacts"] / "job.bin").read_bytes())
            key = roots["volumes/web-secrets"] / "sealforge_protector_key"
            self.assertEqual(b"a" * 32, key.read_bytes())
            self.assertEqual(0o400, key.stat().st_mode & 0o777)
            self.assertEqual([], list(output.glob("**/*.yml")))
            tls_root = roots["host/tls"]
            self.assertEqual(0o700, tls_root.stat().st_mode & 0o777)
            active = tls_root / "active"
            self.assertEqual(0o700, active.stat().st_mode & 0o777)
            self.assertEqual(CERT, (active / "fullchain.pem").read_bytes())
            self.assertEqual(0o600, (active / "fullchain.pem").stat().st_mode & 0o777)
            self.assertEqual(KEY, (active / "key.pem").read_bytes())
            self.assertEqual(0o600, (active / "key.pem").stat().st_mode & 0o777)
            self.assertEqual(CA, (active / "ca.pem").read_bytes())
            self.assertEqual(0o600, (active / "ca.pem").stat().st_mode & 0o777)

    def test_rejects_unsafe_members(self):
        for name, member_type in (("../escaped", tarfile.REGTYPE),
                                  ("/tmp/escaped", tarfile.REGTYPE),
                                  ("volumes/artifacts/../escaped", tarfile.REGTYPE),
                                  ("volumes/artifacts/other", tarfile.LNKTYPE)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                member = tarfile.TarInfo(name)
                member.type = member_type
                data = self.archive(Path(temp), extra=(member, None))
                with self.assertRaisesRegex(backup.BackupError, "Unexpected backup member|Unsafe or duplicate"):
                    backup.read_archive(data)

    def test_rejects_invalid_tls_members(self):
        for name, member_type in (("host/tls/instance.conf", tarfile.REGTYPE),
                                  ("host/tls/.lock", tarfile.REGTYPE),
                                  ("host/tls/active/extra.pem", tarfile.REGTYPE),
                                  ("host/tls/active/key.pem", tarfile.SYMTYPE)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                member = tarfile.TarInfo(name)
                member.type = member_type
                if member_type == tarfile.SYMTYPE:
                    member.linkname = "key.pem"
                data = self.archive(Path(temp), extra=(member, None))
                with self.assertRaisesRegex(
                        backup.BackupError,
                        "Unexpected|Unsafe or duplicate|host/tls subdirectory must be"):
                    backup.read_archive(data)

    def test_missing_protector_does_not_pass_verify(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(backup.BackupError, "Required backup entries"):
                backup.read_archive(self.archive(Path(temp), missing=backup.PROTECTOR))

    def test_invalid_database_header_does_not_pass_verify(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            tls_source = self.make_tls(directory)
            data = build_archive(directory, tls_source, self.manifest, self.compose,
                                 dump=b"not a PostgreSQL archive")
            with self.assertRaisesRegex(backup.BackupError, "Invalid PostgreSQL archive"):
                backup.read_archive(data)

    def test_compose_recipe_is_available_for_restore(self):
        with tempfile.TemporaryDirectory() as temp:
            compose = {}
            backup.read_archive(self.archive(Path(temp)), compose_out=compose)
            self.assertEqual(self.compose, compose)

    def test_compose_digest_must_match(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            tls_source = self.make_tls(directory)
            self.compose[backup.COMPOSE] = b"changed"
            with self.assertRaisesRegex(backup.BackupError, "Compose file does not match"):
                backup.read_archive(self.archive_from(directory, tls_source))

    def test_env_cannot_select_different_compose_files(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            tls_source = self.make_tls(directory)
            env = self.env + b"COMPOSE_FILE=/tmp/not-approved.yml\n"
            with self.assertRaisesRegex(backup.BackupError, "Unsupported deployment settings"):
                backup.read_archive(build_archive(directory, tls_source, self.manifest,
                                                  self.compose, env=env))

    def test_backup_still_rejects_unknown_settings(self):
        with self.assertRaisesRegex(backup.BackupError, "Unsupported deployment settings"):
            backup.settings(b"SEALFORGE_CERT_MAGIC=1\n", backup.ENV_KEYS)

    def test_tui_state_with_host_pcscd_tracking_is_accepted(self):
        data = (
            b"PROJECT_NAME=sealforge\n"
            b"SOURCE=hub\n"
            b"USB=true\n"
            b"HOTPLUG_INSTALLED=true\n"
            b"HOST_PCSCD_STOPPED=false\n"
            b"HOST_PCSCD_SOCKET_WAS_ACTIVE=true\n"
            b"HOST_PCSCD_SOCKET_ENABLED_STATE=enabled\n"
            b"HOST_PCSCD_SERVICE_WAS_ACTIVE=false\n"
            b"HOST_PCSCD_SERVICE_ENABLED_STATE=unknown\n"
        )
        state = backup.settings(data, backup.STATE_KEYS)
        self.assertEqual("sealforge", state["PROJECT_NAME"])
        self.assertEqual("true", state["USB"])
        self.assertEqual("enabled", state["HOST_PCSCD_SOCKET_ENABLED_STATE"])

    def test_tui_state_with_install_stage_and_recovery_markers_is_accepted(self):
        data = (
            b"PROJECT_NAME=sealforge\n"
            b"SOURCE=hub\n"
            b"USB=false\n"
            b"INSTALL_STAGE=deployed\n"
            b"UPGRADE_PENDING=true\n"
            b"SETTINGS_PENDING=false\n"
            b"SYNC_PENDING=false\n"
            b"RESTORE_PENDING=true\n"
            b"RESTORE_TARGET=/opt/sealforge-restored\n"
            b"RESTORE_PROJECT=sealforge-restored-0123456789ab\n"
            b"BACKUP_PENDING=false\n"
            b"BACKUP_TARGET=/opt/backups/sealforge.tar.age\n"
            b"UNINSTALL_PENDING=all\n"
        )
        state = backup.settings(data, backup.STATE_KEYS)
        self.assertEqual("deployed", state["INSTALL_STAGE"])
        self.assertEqual("true", state["RESTORE_PENDING"])
        self.assertEqual("/opt/sealforge-restored", state["RESTORE_TARGET"])
        self.assertEqual("sealforge-restored-0123456789ab", state["RESTORE_PROJECT"])
        self.assertEqual("all", state["UNINSTALL_PENDING"])

    def test_restore_copy_normalizes_group_or_other_writable_modes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            installer = root / "installer"
            stage = root / "stage"
            stage.mkdir()
            for name in ("deploy", "scripts", "src"):
                (installer / name).mkdir(parents=True)
            script = installer / "scripts" / "run.sh"
            source = installer / "src" / "app.cs"
            script.write_text("#!/bin/sh\n", encoding="ascii")
            source.write_text("// test\n", encoding="ascii")
            os.chmod(script, 0o775)
            os.chmod(source, 0o664)
            os.chmod(installer / "src", 0o775)
            for name in ("Directory.Build.props", ".dockerignore", ".env.example", "LICENSE", "NOTICE",
                         "THIRD_PARTY_NOTICES.md", backup.COMPOSE, "docker-compose.prod.yml",
                         "docker-compose.usb.yml"):
                (installer / name).write_text("", encoding="ascii")
            backup.copy_installer(installer, stage)
            self.assertEqual(0o755, stat.S_IMODE((stage / "scripts" / "run.sh").stat().st_mode))
            self.assertEqual(0o644, stat.S_IMODE((stage / "src" / "app.cs").stat().st_mode))
            self.assertEqual(0o755, stat.S_IMODE((stage / "src").stat().st_mode))

    def test_default_backup_parent_is_created_inside_installation(self):
        with tempfile.TemporaryDirectory() as temp:
            stack = Mock(directory=Path(temp))
            target = Path(temp) / "backups" / "fixture.tar.age"
            with patch.object(backup, "checked_directory", side_effect=Path):
                backup.prepare_backup_parent(stack, target)
            self.assertTrue(target.parent.is_dir())
            self.assertEqual(0o700, target.parent.stat().st_mode & 0o777)

    def test_other_path_inside_installation_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            stack = Mock(directory=Path(temp))
            with patch.object(backup, "checked_directory", side_effect=Path):
                with self.assertRaisesRegex(backup.BackupError, "installation backups directory"):
                    backup.prepare_backup_parent(stack, Path(temp) / "pkcs11" / "backup.tar.age")

    def test_recovery_relocates_host_mounts_and_keeps_secret_literals(self):
        with tempfile.TemporaryDirectory() as temp:
            stage = Path(temp)
            values = {"PKCS11_DIR": "/other/host", "TRUST_DIR": "/nowhere",
                      "POSTGRES_PASSWORD": "$fixture value"}
            stack = backup.Stack(stage, "fixture", "local", False)
            backup.write_deployment(stage, stack, values)
            env = backup.settings((stage / ".env").read_bytes(), backup.ENV_KEYS)
            self.assertEqual("$fixture value", env["POSTGRES_PASSWORD"])
            self.assertEqual("./pkcs11", env["PKCS11_DIR"])
            self.assertEqual("./trust", env["TRUST_DIR"])

    def test_restore_publishes_nothing_if_authentication_fails_after_staging(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            payload = self.archive(directory)

            @contextlib.contextmanager
            def invalid_ciphertext(_):
                yield payload
                raise backup.BackupError("Authentication failed")

            def volume_path(project, suffix):
                path = directory / f"{project}_{suffix}"
                path.mkdir()
                return path

            target = directory / "destination"
            with (patch.object(backup, "checked_directory", side_effect=Path),
                  patch.object(backup, "decrypted", side_effect=invalid_ciphertext),
                  patch.object(backup, "docker_text", return_value=""),
                  patch.object(backup, "docker", return_value=Mock(returncode=0)) as docker,
                  patch.object(backup, "volume_path", side_effect=volume_path),
                  patch.object(backup, "subprocess") as mock_subprocess,
                  patch.object(backup, "activate") as activate):
                with self.assertRaisesRegex(backup.BackupError, "Authentication failed"):
                    backup.restore("fixture.tar.age", target, ROOT, replace=None)
            self.assertFalse(target.exists())
            self.assertEqual([], list(directory.glob(".sealforge-restore-*")))
            self.assertEqual(len(backup.VOLUMES), docker.call_count)
            self.assertTrue(all(call.args[:2] == ("volume", "rm") for call in docker.call_args_list))
            activate.assert_not_called()
            mock_subprocess.run.assert_not_called()


class CreateInventoryTests(ArchiveFixture, unittest.TestCase):
    def test_archive_has_one_tls_pair_and_no_runtime_files(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            stack_directory = directory / "stack"
            (stack_directory / "pkcs11").mkdir(parents=True)
            (stack_directory / "trust").mkdir()
            (stack_directory / ".env").write_bytes(
                b"POSTGRES_USER=fixture\nPOSTGRES_PASSWORD=fixture-password\n"
                b"WORKER_DB_PASSWORD=fixture-worker\n")
            (stack_directory / backup.COMPOSE).write_bytes(b"services: {}\n")
            tls = self.make_tls(stack_directory, name="tls", ca=False)
            (tls / "active" / "instance.conf").write_bytes(b"runtime")
            (tls / ".lock").write_bytes(b"")
            (tls / ".stage-x").mkdir()
            volumes = {name: directory / f"volume-{name}" for name in backup.VOLUMES}
            for path in volumes.values():
                path.mkdir()
            (volumes["web-secrets"] / "sealforge_protector_key").write_bytes(b"a" * 32)
            (volumes["app-secrets"] / "Worker__InternalApiSecret").write_bytes(b"synthetic")
            stack = Mock(directory=stack_directory, project="fixture", source="local", usb=False,
                         files=[backup.COMPOSE])
            stack.validate_container_scope.return_value = []
            stack.running.return_value = ["postgres"]
            stack.pg.side_effect = lambda *args, stdout=None, **kwargs: stdout.write(DUMP)
            stream = io.BytesIO()
            age = Mock(stdin=stream, wait=Mock(return_value=0), poll=Mock(return_value=0))
            original_open_regular = backup.open_regular
            target = directory / "backup.tar.age"
            with (patch.object(backup.Stack, "installed", return_value=stack),
                  patch.object(backup, "checked_directory", side_effect=Path),
                  patch.object(backup, "volume_path", side_effect=lambda project, name: volumes[name]),
                  patch.object(backup, "verify_mounts"),
                  patch.object(backup, "open_regular",
                               side_effect=lambda path, trusted=False: original_open_regular(path)),
                  patch.object(backup.subprocess, "Popen", return_value=contextlib.nullcontext(age)),
                  patch.object(stream, "close")):
                backup.create(stack_directory, target)
                data = stream.getvalue()
            self.assertTrue(target.is_file())
            manifest, settings = backup.read_archive(io.BytesIO(data))
            self.assertEqual("fixture", manifest["project"])
            self.assertEqual("fixture", settings["POSTGRES_USER"])
            self.assertEqual(hashlib.sha256(b"services: {}\n").hexdigest(),
                             manifest["compose"][backup.COMPOSE])
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as members:
                tls_names = {name for name in members.getnames()
                             if name == "host/tls" or name.startswith("host/tls/")}
            self.assertEqual({"host/tls", "host/tls/active", "host/tls/active/fullchain.pem",
                              "host/tls/active/key.pem"}, tls_names)
            self.assertNotIn("host/tls/.stage-x", tls_names)


class PassphraseTests(unittest.TestCase):
    def test_passphrase_is_read_from_the_supplied_descriptor(self):
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"fixture-passphrase\n")
        os.close(write_fd)
        self.assertEqual("fixture-passphrase", backup.read_passphrase(read_fd))

    def test_empty_passphrase_is_rejected(self):
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        with self.assertRaisesRegex(backup.BackupError, "Invalid backup passphrase"):
            backup.read_passphrase(read_fd)

    def test_generated_passphrase_reaches_age_through_its_terminal(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            fake = directory / "age"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "with open('/dev/tty', 'r') as tty:\n"
                "    first = tty.readline().strip()\n"
                "    second = tty.readline().strip()\n"
                "if not first or first != second:\n"
                "    sys.exit(2)\n"
                "sys.stdout.write('encrypted:')\n"
                "sys.stdout.write(sys.stdin.read())\n")
            fake.chmod(0o755)
            output = directory / "backup.age"
            with patch.dict(os.environ, {"PATH": f"{directory}:{os.environ['PATH']}"}), \
                    output.open("wb") as encrypted:
                process, master = backup.start_age(encrypted, "fixture-passphrase")
                try:
                    process.stdin.write(b"plaintext")
                    process.stdin.close()
                    self.assertEqual(0, process.wait(timeout=10))
                finally:
                    if master is not None:
                        os.close(master)
            self.assertEqual(b"encrypted:plaintext", output.read_bytes())


class RestoreOrderTests(unittest.TestCase):
    def test_failed_candidate_is_stopped_before_old_deployment_is_restarted(self):
        old = Mock(project="old")
        old.running.return_value = ["postgres", "nginx"]
        candidate = Mock(project="candidate")
        candidate.pg.side_effect = backup.BackupError("invalid dump")
        trace = Mock()
        trace.attach_mock(old, "old")
        trace.attach_mock(candidate, "candidate")
        with self.assertRaisesRegex(backup.BackupError, "invalid dump"):
            backup.activate(candidate, old, io.BytesIO(), {}, Path(tempfile.mkdtemp()))
        compose_events = [(call[0], call.args[0]) for call in trace.mock_calls if call[0].endswith(".compose")]
        self.assertEqual([("old.compose", "down"), ("candidate.compose", "up"),
                          ("candidate.compose", "down"), ("old.compose", "up")], compose_events)
        for stack in (old, candidate):
            self.assertFalse(any(call.args and call.args[0] in ("pull", "build")
                                 for call in stack.compose.call_args_list))
        for call in old.compose.call_args_list:
            self.assertNotIn("--volumes", call.args)

    def test_private_health_failure_stops_candidate_before_nginx_starts(self):
        candidate = Mock(project="candidate")
        target = Path(tempfile.mkdtemp())
        with patch.object(backup, "wait_health", side_effect=backup.BackupError("offline")):
            with self.assertRaisesRegex(backup.BackupError, "offline"):
                backup.activate(candidate, None, io.BytesIO(), {}, target)
        ups = [call.args[-1] for call in candidate.compose.call_args_list if call.args[:1] == ("up",)]
        self.assertIn("sealforge-web", ups)
        self.assertNotIn("nginx", ups)
        last = candidate.compose.call_args_list[-1]
        self.assertEqual("down", last.args[0])
        self.assertNotIn("--volumes", last.args)

    def test_tls_probe_timeout_is_120s(self):
        candidate = Mock(project="candidate")
        target = Path(tempfile.mkdtemp())
        target.joinpath("deploy", "scripts").mkdir(parents=True)
        target.joinpath("deploy", "scripts", "sealforge-tls.py").write_text("#!/usr/bin/env python3\n")
        tls_probe_result = Mock(returncode=0, stderr=Mock())

        with patch.object(backup, "subprocess") as mock_subprocess:
            mock_subprocess.run.return_value = tls_probe_result
            with patch.object(backup, "wait_health"):
                backup.activate(candidate, None, io.BytesIO(), {}, target)
            subprocess_calls = [c for c in mock_subprocess.run.call_args_list
                                if "sealforge-tls.py" in str(c)]
            self.assertEqual(1, len(subprocess_calls))
            timeout = subprocess_calls[0][1].get("timeout")
            self.assertEqual(120, timeout)


class PrepareImagesTests(unittest.TestCase):
    def test_local_config_pulls_base_images_then_builds(self):
        stack = Mock(source="local")
        backup.prepare_images(stack, {})
        self.assertEqual([("config", "--quiet"), ("pull", "postgres", "nginx"), ("build", "--pull")],
                         [call.args for call in stack.compose.call_args_list])


@unittest.skipUnless(os.environ.get("SEALFORGE_TEST_BACKUP_POSTGRES") == "1",
                     "set SEALFORGE_TEST_BACKUP_POSTGRES=1 to use ephemeral PostgreSQL containers")
class NativePostgresTests(unittest.TestCase):
    def test_postgres_exports_and_imports_data_in_separate_projects(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryFile() as dump:
            root = Path(temp)
            stacks = []
            try:
                for name in ("origin", "destination"):
                    directory = root / name
                    directory.mkdir()
                    (directory / ".env").write_text("POSTGRES_USER=fixture\nPOSTGRES_PASSWORD=fixture-db-only\n")
                    (directory / backup.COMPOSE).write_text("""services:
  postgres:
    image: postgres:18-alpine
    environment:
      POSTGRES_USER: ${POSTGRES_USER:?required}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?required}
      POSTGRES_DB: sealforge
    healthcheck:
      test: [CMD-SHELL, pg_isready -h 127.0.0.1 -U fixture -d sealforge]
      interval: 1s
      timeout: 2s
      retries: 30
""")
                    stack = backup.Stack(directory, "sf-backup-test-" + secrets.token_hex(6), "local", False)
                    stacks.append(stack)
                    stack.compose("up", "-d", "--wait", "--wait-timeout", "40", timeout=60)
                    self.assertEqual(1, len(stack.validate_container_scope()))
                    stack.postgres_current()
                source, target = stacks
                source.pg("psql", "-v", "ON_ERROR_STOP=1", "-c",
                          "CREATE TABLE fixture (value text); INSERT INTO fixture VALUES ('restored data');")
                source.pg("pg_dump", "--format=custom", "--no-owner", "--no-acl", stdout=dump)
                dump.seek(0)
                self.assertEqual(b"PGDMP", dump.read(5))
                dump.seek(0)
                dump.flush()
                listing = backup.docker("run", "--rm", "--network", "none", "--pull", "never", "-i",
                                        "postgres:18-alpine", "pg_restore", "--list", stdin=dump, timeout=30)
                self.assertEqual(0, listing.returncode)
                self.assertIn(b"fixture", listing.stdout)
                dump.seek(0)
                self.assertEqual(b"PGDMP", dump.read(5))
                dump.seek(0)
                target.pg("pg_restore", "--single-transaction", "--exit-on-error", "--no-owner", "--no-acl", stdin=dump)
                self.assertEqual(b"restored data", target.pg("psql", "-XAt", "-c", "SELECT * FROM fixture").strip())
            finally:
                for stack in reversed(stacks):
                    stack.compose("down", "--volumes", timeout=45)


class BundleRootsTests(unittest.TestCase):
    def test_bundle_roots_includes_host_tls(self):
        roots = backup.bundle_roots()
        self.assertIn("host/tls", roots)
        self.assertNotIn("host/certs", roots)

    def test_bundle_roots_excludes_nginx_volume(self):
        roots = backup.bundle_roots()
        self.assertNotIn("volumes/nginx-local-certs", roots)


class ApplyPermissionsTests(ArchiveFixture, unittest.TestCase):
    def test_host_tls_files_get_0600(self):
        with tempfile.NamedTemporaryFile() as f:
            member = tarfile.TarInfo()
            member.mode = 0o644
            backup.apply_permissions(f.fileno(), member, "host/tls")
            self.assertEqual(0o600, os.fstat(f.fileno()).st_mode & 0o777)

    def test_read_archive_tls_directory_and_files_get_restrictive_modes(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            output = directory / "restore"
            output.mkdir()
            roots = self.restore_roots(output)
            backup.read_archive(self.archive(directory), roots.__getitem__, io.BytesIO())
            tls_root = roots["host/tls"]
            self.assertEqual(0o700, tls_root.stat().st_mode & 0o777)
            active = tls_root / "active"
            self.assertEqual(0o700, active.stat().st_mode & 0o777)
            for name in ("fullchain.pem", "key.pem", "ca.pem"):
                self.assertEqual(0o600, (active / name).stat().st_mode & 0o777)


class TLSCollectorTests(ArchiveFixture, unittest.TestCase):
    def test_collects_valid_pairs_and_omits_runtime_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "tls"
            for name, entries in (("active", {"fullchain.pem": CERT, "key.pem": KEY, "ca.pem": CA,
                                              "instance.conf": b"runtime"}),
                                  ("previous", {"fullchain.pem": CERT, "key.pem": KEY,
                                                "instance.conf": b"runtime"}),
                                  ("pending", {"key.pem": KEY, "request.csr": b"csr"})):
                (root / name).mkdir(parents=True)
                for filename, content in entries.items():
                    (root / name / filename).write_bytes(content)
            (root / ".lock").write_bytes(b"")
            (root / ".stage-x").mkdir()
            names = {member.name for member, _ in backup._collect_tls(root, "host/tls")}
            self.assertEqual({"host/tls", "host/tls/active", "host/tls/active/fullchain.pem",
                              "host/tls/active/key.pem", "host/tls/active/ca.pem",
                              "host/tls/previous", "host/tls/previous/fullchain.pem",
                              "host/tls/previous/key.pem",
                              "host/tls/pending", "host/tls/pending/key.pem",
                              "host/tls/pending/request.csr"}, names)

    def test_incomplete_previous_and_pending_pairs_are_omitted(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_tls(Path(temp))
            (root / "previous").mkdir()
            (root / "previous" / "key.pem").write_bytes(KEY)
            (root / "pending").mkdir()
            (root / "pending" / "key.pem").write_bytes(KEY)
            names = {member.name for member, _ in backup._collect_tls(root, "host/tls")}
            self.assertIn("host/tls/active", names)
            self.assertNotIn("host/tls/previous", names)
            self.assertNotIn("host/tls/pending", names)

    def test_missing_active_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "tls"
            (root / "pending").mkdir(parents=True)
            (root / "pending" / "key.pem").write_bytes(KEY)
            (root / "pending" / "request.csr").write_bytes(b"csr")
            with self.assertRaisesRegex(backup.BackupError, "host/tls/active is required"):
                list(backup._collect_tls(root, "host/tls"))

    def test_symlink_in_active_raises(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_tls(Path(temp))
            (root / "active" / "key.pem").unlink()
            (root / "active" / "key.pem").symlink_to(root / "active" / "fullchain.pem")
            with self.assertRaisesRegex(backup.BackupError, "must be a regular file"):
                list(backup._collect_tls(root, "host/tls"))

    def test_archive_roundtrip_keeps_tls_pairs_with_restricted_modes(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            tls_source = directory / "tls"
            for name, entries in (("active", {"fullchain.pem": CERT, "key.pem": KEY, "ca.pem": CA}),
                                  ("previous", {"fullchain.pem": CERT, "key.pem": KEY}),
                                  ("pending", {"key.pem": KEY, "request.csr": b"csr"})):
                (tls_source / name).mkdir(parents=True)
                for filename, content in entries.items():
                    (tls_source / name / filename).write_bytes(content)
            output = directory / "restore"
            output.mkdir()
            roots = self.restore_roots(output)
            backup.read_archive(self.archive_from(directory, tls_source), roots.__getitem__, io.BytesIO())
            tls_root = roots["host/tls"]
            self.assertEqual(0o700, tls_root.stat().st_mode & 0o777)
            for name in ("active", "previous", "pending"):
                self.assertEqual(0o700, (tls_root / name).stat().st_mode & 0o777)
            self.assertEqual(CERT, (tls_root / "active" / "fullchain.pem").read_bytes())
            self.assertEqual(KEY, (tls_root / "previous" / "key.pem").read_bytes())
            self.assertEqual(b"csr", (tls_root / "pending" / "request.csr").read_bytes())
            for name in ("active", "previous"):
                for filename in ("fullchain.pem", "key.pem"):
                    self.assertEqual(0o600, (tls_root / name / filename).stat().st_mode & 0o777)
            self.assertEqual(0o600, (tls_root / "pending" / "key.pem").stat().st_mode & 0o777)
            self.assertEqual(0o600, (tls_root / "pending" / "request.csr").stat().st_mode & 0o777)


class RestoreOrderTLSTests(ArchiveFixture, unittest.TestCase):
    def test_tls_probe_runs_after_nginx_starts(self):
        candidate = Mock(project="candidate")
        target = Path(tempfile.mkdtemp())
        target.joinpath("deploy", "scripts").mkdir(parents=True)
        target.joinpath("deploy", "scripts", "sealforge-tls.py").write_text("#!/usr/bin/env python3\n")
        tls_probe_result = Mock(returncode=0, stderr=Mock())

        with patch.object(backup, "subprocess") as mock_subprocess:
            mock_subprocess.run.return_value = tls_probe_result
            with patch.object(backup, "wait_health"):
                backup.activate(candidate, None, io.BytesIO(), {}, target)
            subprocess_calls = [c for c in mock_subprocess.run.call_args_list
                                if "sealforge-tls.py" in str(c)]
            self.assertEqual(1, len(subprocess_calls))
            call_args = subprocess_calls[0][0]
            self.assertIn("--health", call_args[0])
            timeout = subprocess_calls[0][1].get("timeout")
            self.assertEqual(120, timeout)

    def test_tls_probe_failure_blocks_restore(self):
        candidate = Mock(project="candidate")
        target = Path(tempfile.mkdtemp())
        target.joinpath("deploy", "scripts").mkdir(parents=True)
        target.joinpath("deploy", "scripts", "sealforge-tls.py").write_text("#!/usr/bin/env python3\n")
        tls_probe_result = Mock(returncode=1, stderr=Mock())
        tls_probe_result.stderr.decode.return_value = "TLS error"

        with patch.object(backup, "subprocess") as mock_subprocess:
            mock_subprocess.run.return_value = tls_probe_result
            with patch.object(backup, "wait_health"):
                with self.assertRaisesRegex(backup.BackupError, "TLS probe failed"):
                    backup.activate(candidate, None, io.BytesIO(), {}, target)

    def _restore_patches(self, directory, tls_run, manifest_format=None):
        if manifest_format is None:
            payload = self.archive(directory)
        else:
            manifest = {**self.manifest, "format": manifest_format}
            roots = backup.VOLUMES_V2 if manifest_format < backup.FORMAT else backup.VOLUMES
            payload = build_archive(
                directory, self.make_tls(directory), manifest, self.compose,
                roots=backup.bundle_roots(roots))

        @contextlib.contextmanager
        def in_memory_archive(_):
            yield payload

        def volume_path(project, suffix):
            path = directory / f"{project}_{suffix}"
            path.mkdir()
            return path

        real_open = builtins.open

        def fake_open(file, *args, **kwargs):
            if str(file) == "/dev/tty":
                return io.StringIO("RESTORE\n")
            return real_open(file, *args, **kwargs)

        return payload, [
            patch.object(backup, "checked_directory", side_effect=Path),
            patch.object(backup, "decrypted", side_effect=in_memory_archive),
            patch.object(backup, "docker_text", return_value=""),
            patch.object(backup, "docker", return_value=Mock(returncode=0)),
            patch.object(backup, "volume_path", side_effect=volume_path),
            patch.object(backup, "copy_installer"),
            patch.object(backup, "prepare_images"),
            patch.object(backup, "activate"),
            patch.object(backup.subprocess, "run", side_effect=tls_run),
            patch.object(builtins, "open", side_effect=fake_open),
        ]

    def test_restore_installs_the_recipe_stored_in_the_backup(self):
        archived = b"services:\n  fixture:\n    image: fixture\n"
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            target = directory / "destination"
            self.compose = {backup.COMPOSE: archived}
            self.manifest = make_manifest(self.compose)

            def tls_run(command, **kwargs):
                return Mock(returncode=0)

            _, patches = self._restore_patches(directory, tls_run)
            with contextlib.ExitStack() as stack:
                [stack.enter_context(p) for p in patches]
                backup.restore("fixture.tar.age", target, ROOT, replace=None)
            self.assertEqual(archived, (target / backup.COMPOSE).read_bytes())
            self.assertEqual(0o644, (target / backup.COMPOSE).stat().st_mode & 0o777)

    def test_restore_rejects_pre_1_0_0_backup_layouts(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            target = directory / "destination"

            def tls_run(command, **kwargs):
                return Mock(returncode=0)

            _, patches = self._restore_patches(directory, tls_run, manifest_format=2)
            with contextlib.ExitStack() as stack:
                [stack.enter_context(p) for p in patches]
                with self.assertRaisesRegex(backup.BackupError, "predates the 1.0.0"):
                    backup.restore("fixture.tar.age", target, ROOT, replace=None)
            self.assertFalse(target.exists())

    def test_prepare_runs_before_target_is_published(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            target = directory / "destination"
            observed = []

            def tls_run(command, **kwargs):
                observed.append((list(command), target.exists()))
                return Mock(returncode=0)

            _, patches = self._restore_patches(directory, tls_run)
            with contextlib.ExitStack() as stack:
                mocks = [stack.enter_context(p) for p in patches]
                activate = mocks[7]
                backup.restore("fixture.tar.age", target, ROOT, replace=None)
            self.assertEqual(1, len(observed))
            command, target_existed = observed[0]
            self.assertIn("sealforge-tls.py", " ".join(command))
            self.assertIn("prepare", command)
            self.assertFalse(target_existed)
            self.assertTrue(target.exists())
            activate.assert_called_once()
            self.assertEqual([], list(directory.glob(".sealforge-restore-*")))

    def test_prepare_failure_leaves_no_target_or_staging(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            target = directory / "destination"
            failed = Mock(returncode=1)
            failed.stderr.decode.return_value = "TLS prepare error"

            def tls_run(command, **kwargs):
                return failed

            _, patches = self._restore_patches(directory, tls_run)
            with contextlib.ExitStack() as stack:
                mocks = [stack.enter_context(p) for p in patches]
                activate = mocks[7]
                with self.assertRaisesRegex(backup.BackupError, "TLS prepare failed"):
                    backup.restore("fixture.tar.age", target, ROOT, replace=None)
            self.assertFalse(target.exists())
            activate.assert_not_called()
            self.assertEqual([], list(directory.glob(".sealforge-restore-*")))


class InstallerRootTests(unittest.TestCase):
    def test_installer_root_matches_the_packaged_layout(self):
        # The helper lives at <installer>/tui/sealforge-backup.py in both the
        # source checkout and the release tarball.
        self.assertEqual(ROOT, backup.installer_root())


class MountContractTests(unittest.TestCase):
    def _paths(self, root):
        names = (
            "host/tls", "host/trust", "host/pkcs11",
            "volumes/artifacts", "volumes/app-secrets", "volumes/web-secrets",
            "volumes/dataprotection-keys", "volumes/pin-store", "volumes/pin-state",
            "volumes/processing",
        )
        paths = {}
        for name in names:
            path = root / name.replace("/", "-")
            path.mkdir(parents=True, exist_ok=True)
            paths[name] = path
        paths["host/tls"].joinpath("active").mkdir(exist_ok=True)
        return paths

    @staticmethod
    def _container(service, mounts):
        return {
            "Config": {"Labels": {"com.docker.compose.service": service}},
            "Mounts": [
                {"Destination": destination, "Source": str(source),
                 "Type": "bind", "RW": rw}
                for destination, source, rw in mounts
            ],
        }

    def test_shipped_ca_init_child_trust_mounts_are_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = self._paths(root)
            containers = [
                self._container("nginx", [
                    ("/etc/nginx/sealforge-tls", paths["host/tls"] / "active", False),
                ]),
            ]
            for service, roots in backup.DATA_MOUNTS.items():
                containers.append(self._container(service, [
                    (destination, paths[index], False)
                    for destination, index in roots.items()
                ]))
            containers.append(self._container("sealforge-worker-ca-init", [
                ("/etc/ssl/certs/sealforge/tls", paths["host/trust"] / "tls", False),
                ("/etc/ssl/certs/sealforge/code-signing",
                 paths["host/trust"] / "code-signing", False),
            ]))

            backup.verify_mounts(containers, paths)

    def test_ca_init_trust_root_mount_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = self._paths(root)
            containers = [
                self._container("nginx", [
                    ("/etc/nginx/sealforge-tls", paths["host/tls"] / "active", False),
                ]),
            ]
            for service, roots in backup.DATA_MOUNTS.items():
                containers.append(self._container(service, [
                    (destination, paths[index], False)
                    for destination, index in roots.items()
                ]))
            containers.append(self._container("sealforge-worker-ca-init", [
                ("/etc/ssl/certs/sealforge", paths["host/trust"], False),
            ]))

            with self.assertRaisesRegex(backup.BackupError, "missing"):
                backup.verify_mounts(containers, paths)

    def test_backup_accepts_public_warning_health_status(self):
        self.assertIn("Warning", backup.HEALTHY)
        self.assertNotIn("Unhealthy", backup.HEALTHY)


class MainDependencyTests(unittest.TestCase):
    def test_main_requires_age_before_creating_target(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "backup.tar.age"
            with (
                patch.object(backup.os, "geteuid", return_value=0),
                patch.object(backup.platform, "system", return_value="Linux"),
                patch.object(backup.shutil, "which", return_value=None),
                patch.object(backup.sys, "argv", [
                    "sealforge-backup.py", "create", str(target), "--directory", temp,
                ]),
            ):
                with self.assertRaisesRegex(backup.BackupError, "Install age"):
                    backup.main()
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
