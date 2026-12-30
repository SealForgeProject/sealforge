#!/usr/bin/env python3
"""Private helper for the Linux SealForge TUI. Never run code from a backup."""

import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import pty
import re
import secrets
import shutil
import fcntl
import termios
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlsplit


STATE = ".sealforge-tui-state"
COMPOSE = "docker-compose.yml"
HOST_DIRS = ("pkcs11", "trust")
# Frozen layout history. Backups are restorable across the layout change, so
# these tuples must never be derived from the current VOLUMES.
VOLUMES_V1 = ("artifacts", "app-secrets", "dataprotection-keys", "pin-store")
VOLUMES_V2 = ("artifacts", "app-secrets", "dataprotection-keys", "pin-store", "pin-state", "processing")
VOLUMES = VOLUMES_V2 + ("web-secrets",)
WRITERS = ("nginx", "sealforge-web", "sealforge-worker-jsign")
DATA_MOUNTS = {
    "sealforge-web": {"/var/lib/sealforge/artifacts": "volumes/artifacts",
                      "/run/sealforge-secrets": "volumes/app-secrets",
                      "/run/sealforge-web-secrets": "volumes/web-secrets",
                      "/var/lib/sealforge/dataprotection-keys": "volumes/dataprotection-keys"},
    "sealforge-worker-jsign": {"/var/lib/sealforge/artifacts": "volumes/artifacts",
                               "/run/sealforge-secrets": "volumes/app-secrets",
                               "/var/lib/sealforge/pin": "volumes/pin-store",
                               "/var/lib/sealforge/pin-state": "volumes/pin-state",
                               "/var/lib/sealforge/processing": "volumes/processing",
                               "/usr/lib/pkcs11": "host/pkcs11"},
}
ENV_KEYS = (
    "POSTGRES_USER", "POSTGRES_PASSWORD", "WORKER_DB_PASSWORD", "APP_UID", "WORKER_MEM_LIMIT",
    "PKCS11_DIR", "TRUST_DIR", "SEALFORGE_PUBLIC_URL",
    "SEALFORGE_MAX_UPLOAD_SIZE",
    "SEALFORGE_UPDATE_CHECK",
    "SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE",
    "SEALFORGE_IMAGE_VERSION", "SEALFORGE_WEB_IMAGE_DIGEST", "SEALFORGE_WORKER_IMAGE_DIGEST",
    "SEALFORGE_HTTPS_PORT",
)
STATE_KEYS = (
    "PROJECT_NAME", "SOURCE", "USB", "HOTPLUG_INSTALLED",
    "HOST_PCSCD_STOPPED", "HOST_PCSCD_SOCKET_WAS_ACTIVE",
    "HOST_PCSCD_SOCKET_ENABLED_STATE", "HOST_PCSCD_SERVICE_WAS_ACTIVE",
    "HOST_PCSCD_SERVICE_ENABLED_STATE",
    # Install/resume state and half-finished operation recovery markers.
    "INSTALL_STAGE", "UPGRADE_PENDING", "SETTINGS_PENDING", "SYNC_PENDING",
    "RESTORE_PENDING", "RESTORE_TARGET", "RESTORE_PROJECT",
    "BACKUP_PENDING", "BACKUP_TARGET", "UNINSTALL_PENDING",
)
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
LITERAL = re.compile(r"[A-Za-z0-9_./:@%+=,-]*")
METADATA_LIMIT = 64 * 1024
DOCKER_SOCKET = "unix:///var/run/docker.sock"
HEALTHY = ("Healthy", "Degraded", "Warning")
FORMAT = 3
PROTECTOR = "volumes/web-secrets/sealforge_protector_key"
LEGACY_PROTECTOR = "volumes/app-secrets/sealforge_protector_key"
INTERNAL_SECRET = "volumes/app-secrets/Worker__InternalApiSecret"


class BackupError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise BackupError(message)


def checked_directory(path):
    """Only use canonical directories whose ancestors a non-root user cannot replace."""
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "Use an absolute path without symbolic links.")
    for parent in (path, *path.parents):
        info = parent.stat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "Select a directory controlled by root.")
    return path


@contextlib.contextmanager
def open_regular(path, *, trusted=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode), "Expected a regular file.")
        if trusted:
            require(info.st_uid == 0 and not info.st_mode & 0o022, "Deployment files must be controlled by root.")
        yield stream


def read_small(stream):
    data = stream.read(METADATA_LIMIT + 1)
    require(len(data) <= METADATA_LIMIT, "Backup metadata is too large.")
    return data


def settings(data, allowed):
    """Parse TUI-written literals only. Never source a dotenv or a state file."""
    values = {}
    for line in data.decode("utf-8").split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, value = line.partition("=")
        require(separator and key in allowed and key not in values, "Unsupported deployment settings.")
        if not LITERAL.fullmatch(value):
            require(len(value) > 1 and value.startswith("'") and value.endswith("'")
                    and "'" not in value[1:-1] and value.isprintable(),
                    "Unsupported deployment setting value.")
            value = value[1:-1]
        values[key] = value
    return values


def recipe(source, usb):
    require(source in ("local", "hub") and type(usb) is bool, "Unsupported Compose selection.")
    files = [COMPOSE]
    if source == "hub":
        files.append("docker-compose.prod.yml")
    if usb:
        files.append("docker-compose.usb.yml")
    return files


def read_manifest(data):
    manifest = json.loads(data)
    require(isinstance(manifest, dict) and manifest.get("format") in (1, 2, FORMAT)
            and manifest.get("postgres") == 18, "Unsupported backup format or PostgreSQL version.")
    project = manifest.get("project")
    require(isinstance(project, str) and PROJECT.fullmatch(project), "Invalid backup project name.")
    require(manifest.get("arch") in ("aarch64", "x86_64"), "Unsupported backup platform.")
    files = recipe(manifest.get("source"), manifest.get("usb"))
    require(isinstance(manifest.get("compose"), dict) and set(manifest["compose"]) == set(files)
            and all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in manifest["compose"].values()), "Invalid Compose manifest.")
    return manifest


def bundle_roots(volumes=VOLUMES):
    return {*(f"host/{name}" for name in HOST_DIRS), "host/tls", *(f"volumes/{name}" for name in volumes)}


def write_member(archive, name, data):
    member = tarfile.TarInfo(name)
    member.size = len(data)
    archive.addfile(member, io.BytesIO(data))


def collect_tree(root, prefix, keep_owner):
    def walk(path, name):
        require(len(name) <= 4096 and name.isprintable(), "A selected directory contains an unsupported file name.")
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) and not keep_owner:
            resolved = path.resolve(strict=True)
            require(resolved.is_relative_to(root) and resolved.is_file(),
                    "Host symlinks must point to files inside the selected directory.")
            path, info = resolved, resolved.stat()
        member = tarfile.TarInfo(name)
        member.mode = stat.S_IMODE(info.st_mode) & 0o777
        if keep_owner:
            member.uid, member.gid = info.st_uid, info.st_gid
        if stat.S_ISDIR(info.st_mode):
            member.type = tarfile.DIRTYPE
            yield member, None
            for child in sorted(path.iterdir()):
                yield from walk(child, f"{name}/{child.name}")
        else:
            require(stat.S_ISREG(info.st_mode), "A selected directory contains an unsupported file type.")
            member.size = info.st_size
            yield member, path
    yield from walk(root, prefix)


def _collect_tls(root, prefix):
    root_info = root.lstat()
    require(stat.S_ISDIR(root_info.st_mode) and not stat.S_ISLNK(root_info.st_mode),
            "host/tls must be a real directory.")
    children = sorted(root.iterdir())
    require(any(child.name == "active" for child in children), "host/tls/active is required.")
    root_member = tarfile.TarInfo(prefix); root_member.mode = stat.S_IMODE(root_info.st_mode) & 0o777
    root_member.type = tarfile.DIRTYPE; yield root_member, None
    allowed = {"active": ({"fullchain.pem", "key.pem"}, {"fullchain.pem", "key.pem", "ca.pem"}, True),
               "previous": ({"fullchain.pem", "key.pem"}, {"fullchain.pem", "key.pem", "ca.pem"}, False),
               "pending": ({"key.pem", "request.csr"}, {"key.pem", "request.csr"}, False)}
    for child in children:
        if child.name == ".lock" or child.name.startswith(".stage-"):
            continue
        require(child.name in allowed, f"Unexpected host/tls entry: {child.name}")
        info = child.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),
                f"host/tls/{child.name} must be a real directory.")
        required, valid, must_exist = allowed[child.name]
        files = {}
        for item in sorted(child.iterdir()):
            if item.name == "instance.conf":
                continue
            require(item.name in valid, f"Unexpected file host/tls/{child.name}/{item.name}")
            item_info = item.lstat()
            require(stat.S_ISREG(item_info.st_mode) and not stat.S_ISLNK(item_info.st_mode)
                    and item_info.st_nlink == 1, f"host/tls/{child.name}/{item.name} must be a regular file.")
            files[item.name] = item
        if not required <= set(files):
            require(not must_exist, f"host/tls/{child.name} must contain {sorted(required)}")
            continue
        member = tarfile.TarInfo(f"{prefix}/{child.name}"); member.mode = stat.S_IMODE(info.st_mode) & 0o777
        member.type = tarfile.DIRTYPE; yield member, None
        for name in sorted(files):
            item = files[name]; item_info = item.lstat()
            file_member = tarfile.TarInfo(f"{prefix}/{child.name}/{name}")
            file_member.mode = stat.S_IMODE(item_info.st_mode) & 0o777
            file_member.size = item_info.st_size
            yield file_member, item


def write_archive(stream, manifest, env, compose_files, dump, entries):
    with tarfile.open(fileobj=stream, mode="w|") as archive:
        write_member(archive, "manifest.json", json.dumps(manifest).encode())
        write_member(archive, "host/.env", env)
        for name, data in compose_files.items():
            write_member(archive, f"host/{name}", data)
        member = tarfile.TarInfo("database.dump")
        member.size = dump.seek(0, os.SEEK_END)
        dump.seek(0)
        archive.addfile(member, dump)
        for member, path in entries:
            if path is None:
                archive.addfile(member)
            else:
                with open_regular(path) as data:
                    archive.addfile(member, data)


def read_archive(stream, destination=None, dump=None, restore_mode=False, dump_limit=None, manifest_validator=None, restore_reserve=0, dump_free_bytes=None, compose_out=None):
    """Validate every entry without using tar's pathname, owner or link extraction."""
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        first = archive.next()
        require(first and first.name == "manifest.json" and first.isreg(), "Invalid backup manifest.")
        manifest = read_manifest(read_small(archive.extractfile(first)))
        if restore_mode and manifest["format"] < FORMAT:
            require(False,
                    "This backup predates the 1.0.0 volume layout and cannot be activated by this "
                    "installer. Restore it with the release that produced it, then upgrade.")
        if manifest_validator is not None:
            manifest_validator(manifest)
        if manifest["format"] >= FORMAT:
            volumes = VOLUMES
            protector = PROTECTOR
        elif manifest["format"] == 2:
            # Two format-2 layouts existed: the first kept the protector key in
            # app-secrets, the second already used web-secrets. Accept both.
            volumes = (*VOLUMES_V2, "web-secrets")
            protector = None
        else:
            # 49a9c57 wrote format 1 archives with pin-state but no processing.
            volumes = VOLUMES_V1
            protector = LEGACY_PROTECTOR
        allowed_roots = bundle_roots((*volumes, "pin-state"))
        required_roots = bundle_roots(VOLUMES_V2 if manifest["format"] == 2 else volumes)
        seen = {"manifest.json"}
        directories = set()
        owners = []
        compose_files = {f"host/{name}": digest for name, digest in manifest["compose"].items()}
        required = required_roots | set(compose_files) | {"host/.env", "database.dump", INTERNAL_SECRET, "host/tls/active", "host/tls/active/fullchain.pem", "host/tls/active/key.pem"}
        if protector is not None:
            required.add(protector)
        while (member := archive.next()) is not None:
            name = member.name
            path = PurePosixPath(name)
            require(len(seen) < 200_000 and name not in seen and len(name) <= 4096
                    and not path.is_absolute() and name == str(path) and ".." not in path.parts
                    and name.isprintable() and (member.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE))
                    and 0 <= member.uid < 2**31 and 0 <= member.gid < 2**31
                    and member.size >= 0 and (not member.isdir() or member.size == 0),
                    "Unsafe or duplicate backup member.")
            seen.add(name)
            if name == "host/.env" or name in compose_files:
                require(member.isreg(), "Invalid deployment settings entry.")
                data = read_small(archive.extractfile(member))
                if name == "host/.env":
                    env = settings(data, ENV_KEYS)
                else:
                    require(hashlib.sha256(data).hexdigest() == compose_files[name],
                            "Compose file does not match the backup manifest.")
                    if compose_out is not None:
                        compose_out[name.removeprefix("host/")] = data
                continue
            if name == "database.dump":
                require(member.isreg() and member.size > 5, "Missing PostgreSQL archive.")
                if dump_limit is not None:
                    require(member.size <= dump_limit,
                            "Not enough free space for the database dump.")
                if dump_free_bytes is not None:
                    # Earlier members may have consumed the space measured at
                    # the start, so check again immediately before the dump.
                    require(dump_free_bytes() >= member.size + restore_reserve,
                            "Not enough free space for the database dump.")
                with archive.extractfile(member) as data:
                    header = data.read(5)
                    require(header == b"PGDMP", "Invalid PostgreSQL archive.")
                    if dump is not None:
                        dump.write(header)
                        shutil.copyfileobj(data, dump)
                continue
            root = "/".join(path.parts[:2])
            require(root in allowed_roots and (name != root or member.isdir()), "Unexpected backup member.")
            if name == "host/tls":
                require(member.isdir() and not member.issym() and not member.islnk(), "host/tls must be a real directory.")
            if name.startswith("host/tls/"):
                require(not member.issym() and not member.islnk(), "host/tls must not contain links.")
                depth = len(path.parts)
                if depth == 3:
                    require(path.parts[2] in ("active", "previous", "pending") and member.isdir(),
                            "host/tls subdirectory must be active, previous, or pending.")
                elif depth == 4:
                    parent, filename = path.parts[2], path.parts[3]
                    valid = {"fullchain.pem", "key.pem", "ca.pem"} if parent in ("active", "previous") else ({"key.pem", "request.csr"} if parent == "pending" else set())
                    require(parent in ("active", "previous", "pending") and filename in valid and member.isreg(),
                            f"Unexpected host/tls entry: {name}")
                else:
                    require(False, f"Unexpected host/tls entry: {name}")
            if name in (PROTECTOR, LEGACY_PROTECTOR, INTERNAL_SECRET):
                require(member.isreg() and (member.size == 32 if name != INTERNAL_SECRET else member.size > 0),
                        "Required application key material is missing or invalid.")
            if name != root:
                require(str(path.parent) in directories, "Backup parent directory is missing.")
            if member.isdir():
                directories.add(name)
            if destination is not None:
                dest = destination(root) / Path(*path.parts[2:])
                if member.isdir():
                    if name != root or not dest.exists():
                        dest.mkdir(mode=0o700)
                    owners.append((dest, member, root.startswith("volumes/"), root.startswith("host/tls")))
                else:
                    require(shutil.disk_usage(dest.parent).free >= member.size + restore_reserve,
                            "Not enough free space for the restore.")
                    with dest.open("xb") as out, archive.extractfile(member) as data:
                        shutil.copyfileobj(data, out)
                        apply_permissions(out.fileno(), member, root)
        require(required <= seen, "Required backup entries are missing.")
        if manifest["format"] == 2:
            require(LEGACY_PROTECTOR in seen or PROTECTOR in seen,
                    "The format-2 backup has no SecretProtector key.")
        for parent, pair in (("previous", {"key.pem", "fullchain.pem"}),
                             ("pending", {"key.pem", "request.csr"})):
            if f"host/tls/{parent}" in seen:
                require(all(f"host/tls/{parent}/{name}" in seen for name in pair),
                        f"host/tls/{parent} must contain {sorted(pair)} when present.")
        # Drain tar's read-ahead as well as the pipe, so age authenticates the final chunk.
        while data := archive.fileobj.read(65536):
            require(not any(data), "Unexpected data after the backup archive.")
    for dest, member, keep_owner, is_tls in reversed(owners):
        if keep_owner:
            os.chown(dest, member.uid, member.gid)
        if is_tls:
            os.chmod(dest, 0o700 if member.isdir() else 0o600)
        else:
            os.chmod(dest, member.mode & 0o777 if keep_owner else 0o755)
    return manifest, env


def apply_permissions(fd, member, root):
    if root.startswith("volumes/"):
        os.fchown(fd, member.uid, member.gid)
        os.fchmod(fd, member.mode & (0o700 if root != "volumes/artifacts" else 0o777))
    else:
        os.fchmod(fd, 0o600 if root == "host/tls" else 0o644)


@contextlib.contextmanager
def decrypted(path):
    with open_regular(path) as ciphertext, subprocess.Popen(
            ["age", "--decrypt"], stdin=ciphertext, stdout=subprocess.PIPE) as age:
        try:
            yield age.stdout
        except BaseException:
            if age.poll() is None:
                age.terminate()
            raise
        require(age.wait() == 0, "Backup decryption or authentication failed.")


def docker(*args, stdout=subprocess.PIPE, stdin=None, timeout=1800):
    env = {key: value for key, value in os.environ.items()
           if key not in ENV_KEYS and not key.startswith(("DOCKER_", "COMPOSE_"))}
    return subprocess.run(["docker", "--host", DOCKER_SOCKET, *args], stdin=stdin,
                          stdout=stdout, stderr=subprocess.DEVNULL, env=env, timeout=timeout)


def docker_text(*args):
    result = docker(*args, timeout=30)
    require(result.returncode == 0, "A local Docker inventory command failed.")
    return result.stdout.decode().strip()


class Stack:
    def __init__(self, directory, project, source, usb):
        require(PROJECT.fullmatch(project), "Invalid Compose project name.")
        self.directory, self.project, self.source, self.usb = directory, project, source, usb
        self.files = recipe(source, usb)

    @classmethod
    def installed(cls, directory):
        directory = checked_directory(directory)
        with open_regular(directory / STATE, trusted=True) as state_file:
            state = settings(read_small(state_file), STATE_KEYS)
        require(state.get("USB") in ("true", "false"), "Invalid TUI state.")
        stack = cls(directory, state.get("PROJECT_NAME", ""), state.get("SOURCE"), state["USB"] == "true")
        for name in (*stack.files, ".env"):
            with open_regular(directory / name, trusted=True):
                pass
        return stack

    def compose(self, *args, stdout=subprocess.PIPE, stdin=None, timeout=1800):
        flags = ["--project-directory", str(self.directory), "--env-file", str(self.directory / ".env"),
                 "--project-name", self.project]
        for name in self.files:
            flags += ["-f", str(self.directory / name)]
        result = docker("compose", *flags, *args, stdout=stdout, stdin=stdin, timeout=timeout)
        require(result.returncode == 0, f"Compose {args[0]} failed for project {self.project}.")
        return result.stdout

    def validate_container_scope(self):
        ids = docker_text("ps", "-aq", "--filter", f"label=com.docker.compose.project={self.project}").splitlines()
        containers = json.loads(docker_text("inspect", *ids)) if ids else []
        for container in containers:
            labels = container["Config"]["Labels"]
            require(labels.get("com.docker.compose.project.working_dir") == str(self.directory)
                    and labels.get("com.docker.compose.project.config_files", "").split(",")
                    == [str(self.directory / name) for name in self.files],
                    "The project is running with a different directory or Compose selection.")
        return containers

    def running(self):
        return self.compose("ps", "--services", "--status", "running", timeout=30).decode().splitlines()

    def pg(self, command, *args, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=1800):
        # The shell fragment is fixed. No credentials or interpolated host values go in argv.
        if stdin != subprocess.DEVNULL:
            stdin.flush()  # Synchronize a buffered file's logical position with the child process FD.
        return self.compose("exec", "-T", "postgres", "sh", "-ec",
                            'tool=$1; shift; export PGPASSWORD="$POSTGRES_PASSWORD"; '
                            'exec "$tool" --no-password --host=127.0.0.1 '
                            '--username="$POSTGRES_USER" --dbname=sealforge "$@"',
                            "sealforge-backup", command, *args, stdout=stdout, stdin=stdin, timeout=timeout)

    def postgres_current(self):
        # The image's initialization server listens only on a Unix socket.
        deadline = time.monotonic() + 30
        while True:
            try:
                version = self.pg("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-c", "SHOW server_version_num",
                                  timeout=5).strip()
                break
            except (BackupError, subprocess.TimeoutExpired):
                require(time.monotonic() < deadline, "PostgreSQL is not ready or did not accept its credentials.")
                time.sleep(1)
        require(version.isdigit() and int(version) // 10000 == 18, "PostgreSQL 18 is required.")

    def quiesce(self, running):
        ingress = [name for name in running if name in WRITERS[:2]]
        if ingress:
            self.compose("stop", "--timeout", "60", *ingress, timeout=150)
        if "sealforge-worker-jsign" in running:
            self.require_idle_jobs()
            self.compose("stop", "--timeout", "60", "sealforge-worker-jsign", timeout=90)
            self.require_idle_jobs()
        require(not set(self.running()).intersection(WRITERS), "The deployment still has running writers.")

    def require_idle_jobs(self):
        active = self.pg("psql", "-XAt", "-v", "ON_ERROR_STOP=1", "-c",
                         """SELECT count(*) FROM public.signing_jobs
                            WHERE "Status" IN ('Created', 'Queued', 'Processing', 'AwaitingAdminApproval')
                            OR "LeaseExpiresAt" > now()""", timeout=30).strip()
        require(active == b"0", "Signing work is pending. Settle the queue or pause an idle worker and retry.")


def compose_contents(directory, files):
    contents = {}
    for name in files:
        with open_regular(directory / name) as stream:
            contents[name] = read_small(stream)
    return contents


def volume_path(project, suffix):
    name = f"{project}_{suffix}"
    volume = json.loads(docker_text("volume", "inspect", name))[0]
    labels = volume["Labels"] or {}
    root = Path(docker_text("info", "--format", "{{.DockerRootDir}}")).resolve(strict=True)
    expected = checked_directory(root / "volumes" / name) / "_data"
    require(volume["Driver"] == "local" and not volume["Options"]
            and labels.get("com.docker.compose.project") == project
            and labels.get("com.docker.compose.volume") == suffix
            and Path(volume["Mountpoint"]).resolve(strict=True) == expected
            and expected.is_dir(), "Unsupported Docker volume layout.")
    return expected


def install_recipe(stage, compose_files):
    # Keep the Compose recipe of the release that produced the backup. This
    # lets a newer TUI restore a deployment created by an older release.
    for name, data in compose_files.items():
        path = stage / name
        path.write_bytes(data)
        path.chmod(0o644)


def verify_mounts(containers, paths):
    matched = set()
    for container in containers:
        service = container["Config"]["Labels"].get("com.docker.compose.service")
        mounts = {mount["Destination"]: mount for mount in container["Mounts"]
                  if mount.get("Source")}
        if service == "nginx":
            mount = mounts.get("/etc/nginx/sealforge-tls")
            require(mount is not None, "nginx must mount /etc/nginx/sealforge-tls.")
            require(mount.get("Type") == "bind" and mount.get("RW") is False,
                    "nginx TLS mount must be a read-only bind mount.")
            require(Path(mount["Source"]).resolve() == Path(paths["host/tls"]).resolve() / "active",
                    "nginx TLS mount source must resolve to host/tls/active.")
            matched.add("nginx")
        if service == "sealforge-worker-ca-init":
            # The importer mounts each trust purpose as its own child directory;
            # it never sees the trust root itself.
            for child in ("tls", "code-signing"):
                destination = f"/etc/ssl/certs/sealforge/{child}"
                mount = mounts.get(destination)
                require(mount is not None, f"{service} is missing the {destination} mount.")
                require(
                    Path(mount["Source"]).resolve() ==
                    (Path(paths["host/trust"]) / child).resolve(),
                    "The running containers use different trust mounts than the TUI settings.")
            matched.add(service)
        elif service in DATA_MOUNTS:
            for destination, root in DATA_MOUNTS[service].items():
                mount = mounts.get(destination)
                require(mount is not None, f"{service} is missing the {destination} mount.")
                require(Path(mount["Source"]).resolve() == Path(paths[root]).resolve(),
                        "The running containers use different data mounts than the TUI settings.")
            matched.add(service)
    require(set(WRITERS) <= matched, "The deployment is missing a managed application container.")


def prepare_backup_parent(stack, target):
    target = Path(target)
    parent = target.parent
    backups = stack.directory / "backups"
    if target.is_relative_to(stack.directory):
        require(parent == backups,
                "Write the backup in the installation backups directory or outside the installation directory.")
        require(not backups.is_symlink(),
                "The installation backups directory must not be a symbolic link.")
        if not backups.exists():
            try:
                os.mkdir(backups, 0o700)
            except FileExistsError:
                pass
            except OSError:
                raise BackupError("Could not create the installation backups directory.") from None
        require(backups.is_dir() and not backups.is_symlink(),
                "The installation backups directory must be a real directory.")
        checked_directory(backups)
        checked_directory(parent)
        return parent
    checked_directory(parent)
    return parent


def read_passphrase(fd):
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            value = stream.readline().rstrip("\n")
    except OSError:
        raise BackupError("Could not read the generated backup passphrase.") from None
    require(value and len(value) <= 1024, "Invalid backup passphrase.")
    return value


def start_age(encrypted, passphrase=None):
    if passphrase is None:
        return subprocess.Popen(["age", "--passphrase"], stdin=subprocess.PIPE, stdout=encrypted), None
    master, slave = pty.openpty()
    try:
        def acquire_terminal():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        process = subprocess.Popen(
            ["age", "--passphrase"], stdin=subprocess.PIPE, stdout=encrypted,
            stderr=slave, preexec_fn=acquire_terminal, pass_fds=(slave,))
    finally:
        os.close(slave)
    try:
        os.write(master, ((passphrase + "\n") * 2).encode())
    except OSError:
        pass
    return process, master


def create(source, target, passphrase_fd=None):
    stack = Stack.installed(source)
    target = Path(target)
    prepare_backup_parent(stack, target)
    require(not target.exists() and not target.is_symlink(), "Backup output already exists.")
    passphrase = read_passphrase(passphrase_fd) if passphrase_fd is not None else None
    print("Checking the deployment and container scope ...", flush=True)
    containers = stack.validate_container_scope()
    with open_regular(stack.directory / ".env") as source_env:
        env = read_small(source_env)
    values = settings(env, ENV_KEYS)
    compose_files = compose_contents(stack.directory, stack.files)
    manifest = {
        "format": FORMAT, "postgres": 18, "arch": platform.machine(), "project": stack.project,
        "source": stack.source, "usb": stack.usb,
        "compose": {name: hashlib.sha256(data).hexdigest() for name, data in compose_files.items()},
    }
    paths = {}
    tls_dir = stack.directory / "tls"
    tls_path = checked_directory(tls_dir)
    require(tls_path != Path("/") and not stack.directory.is_relative_to(tls_path),
            "Select dedicated certificate, trust, and PKCS#11 directories.")
    require(not target.is_relative_to(tls_path), "Write the backup outside the selected host directories.")
    tls_real = Path(os.path.realpath(tls_path))
    for key, default in (("PKCS11_DIR", "./pkcs11"), ("TRUST_DIR", "./trust")):
        value = values.get(key) or default
        other = Path(os.path.realpath(value if os.path.isabs(value) else stack.directory / value))
        common = os.path.commonpath([str(tls_real), str(other)])
        require(common not in (str(tls_real), str(other)),
                "TLS directory must not overlap with PKCS#11 or TRUST directories.")
    paths["host/tls"] = tls_path
    for name in HOST_DIRS:
        path = stack.directory / values.get({"pkcs11": "PKCS11_DIR", "trust": "TRUST_DIR"}.get(name, ""),
                                            f"./{name}")
        path = checked_directory(path)
        require(path != Path("/") and not stack.directory.is_relative_to(path),
                "Select dedicated certificate, trust, and PKCS#11 directories.")
        require(not target.is_relative_to(path), "Write the backup outside the selected host directories.")
        paths[f"host/{name}"] = path
    print("Validating host mounts and volume storage ...", flush=True)
    for name in VOLUMES:
        paths[f"volumes/{name}"] = volume_path(stack.project, name)
    verify_mounts(containers, paths)
    for volume, name, size in (("web-secrets", "sealforge_protector_key", 32),
                               ("app-secrets", "Worker__InternalApiSecret", None)):
        with open_regular(paths[f"volumes/{volume}"] / name) as secret:
            length = os.fstat(secret.fileno()).st_size
            require(length == size if size is not None else length > 0,
                    "Required application key material is missing or invalid.")
    running = stack.running()
    require("postgres" in running, "The source database must be running.")
    stack.postgres_current()
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".sealforge-", delete=False) as encrypted:
        partial = Path(encrypted.name)
        try:
            age_process, age_master = start_age(encrypted, passphrase)
            try:
                with age_process as age:
                    try:
                        print("Pausing application writers ...", flush=True)
                        stack.quiesce(running)
                        with tempfile.TemporaryFile(dir=target.parent) as dump:
                            print("Dumping the PostgreSQL database ...", flush=True)
                            stack.pg("pg_dump", "--format=custom", "--no-owner", "--no-acl", stdout=dump)
                            print("Collecting deployment files, volumes and TLS store ...", flush=True)
                            tls_lock = tls_path / ".lock"
                            # Shared lock must encompass actual encrypted archive WRITE, not just inventory.
                            with open_regular(tls_lock, trusted=True) as tls_lock_file:
                                fcntl.flock(tls_lock_file.fileno(), fcntl.LOCK_SH)
                                try:
                                    tls_entries = [e for e in _collect_tls(tls_path, "host/tls")]
                                    # host/tls uses _collect_tls above so .lock and instance.conf stay out.
                                    entries = [entry for root, path in paths.items() if root != "host/tls"
                                               for entry in collect_tree(path, root, root.startswith("volumes/"))]
                                    entries.extend(tls_entries)
                                    require(len(entries) + len(compose_files) + 3 <= 200_000,
                                            "The selected files exceed the supported archive member count.")
                                    require(shutil.disk_usage(target.parent).free >= dump.seek(0, os.SEEK_END)
                                            + sum(member.size + 1024 for member, _ in entries) + 64 * 1024,
                                            "Not enough free space for the backup.")
                                    print("Encrypting the backup ...", flush=True)
                                    write_archive(age.stdin, manifest, env, compose_files, dump, entries)
                                finally:
                                    fcntl.flock(tls_lock_file.fileno(), fcntl.LOCK_UN)
                            age.stdin.close()
                        require(age.wait() == 0, "Backup encryption failed.")
                        encrypted.flush()
                        os.fsync(encrypted.fileno())
                        os.link(partial, target)
                        print(f"Encrypted backup written to {target}.", flush=True)
                    finally:
                        if age.poll() is None:
                            age.terminate()
                        resume = [name for name in running if name in WRITERS]
                        if resume:
                            print("Restarting application writers ...", flush=True)
                            stack.compose("start", *resume, timeout=120)
            finally:
                if age_master is not None:
                    os.close(age_master)
        finally:
            partial.unlink(missing_ok=True)


def write_deployment(stage, stack, values):
    values.update(PKCS11_DIR="./pkcs11", TRUST_DIR="./trust")
    with (stage / ".env").open("x") as output:
        for key, value in values.items():
            literal = value if LITERAL.fullmatch(value) else f"'{value}'"
            output.write(f"{key}={literal}\n")
    with (stage / STATE).open("x") as output:
        output.write(f"PROJECT_NAME={stack.project}\nSOURCE={stack.source}\n"
                     f"USB={str(stack.usb).lower()}\nHOTPLUG_INSTALLED=false\n")


def copy_installer(installer, stage):
    # Only the independently trusted installer supplies executable content.
    for name in ("deploy", "scripts", "src"):
        shutil.copytree(installer / name, stage / name,
                        ignore=shutil.ignore_patterns("bin", "obj", "__pycache__"))
    for name in ("Directory.Build.props", ".dockerignore", ".env.example", "LICENSE", "NOTICE",
                 "THIRD_PARTY_NOTICES.md", COMPOSE, "docker-compose.prod.yml", "docker-compose.usb.yml"):
        shutil.copyfile(installer / name, stage / name)
    # A developer checkout can carry group/other-writable modes (for example
    # 0775/0664 from a permissive umask). The restored deployment must satisfy
    # the same root-owned, go-w-free trust contract as a fresh install.
    for name in ("deploy", "scripts", "src"):
        root = stage / name
        for path in (root, *root.rglob("*")):
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),
                    "Unsupported installer file type.")
            mode = stat.S_IMODE(info.st_mode) & 0o777 & ~0o022
            if stat.S_ISDIR(info.st_mode):
                mode |= 0o700
            path.chmod(mode)


def prepare_images(stack, values):
    print("Validating the Compose model ...", flush=True)
    stack.compose("config", "--quiet", timeout=30)
    if stack.source == "hub":
        # Keep the same protected-register validation used by the installer.
        image_keys = [key for key in ENV_KEYS if key == "SEALFORGE_IMAGE_VERSION" or key.endswith("_DIGEST")]
        require(all(values.get(key) for key in image_keys), "Pinned image inputs are missing from the backup.")
        env = {**os.environ, **{key: values[key] for key in image_keys}}
        print("Verifying release image metadata ...", flush=True)
        result = subprocess.run(["bash", str(stack.directory / "deploy/scripts/verify-production-images.sh")],
                                env=env, cwd=stack.directory, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=120)
        require(result.returncode == 0, "Image version, digests or platform did not pass release preflight.")
        print("Pulling application images ...", flush=True)
        stack.compose("pull")
    else:
        print("Pulling base images and building the application (this can take a while) ...", flush=True)
        stack.compose("pull", "postgres", "nginx")
        stack.compose("build", "--pull")


def wait_health(url, host):
    for _ in range(30):
        result = subprocess.run(["curl", "--silent", "--fail", "--noproxy", "*",
                                 "--max-time", "3", "--header", f"Host: {host}", url],
                                stdout=subprocess.PIPE, timeout=5)
        if result.returncode == 0:
            try:
                if json.loads(result.stdout).get("status") in HEALTHY:
                    return
            except (ValueError, AttributeError):
                pass
        time.sleep(2)
    raise BackupError("Restored service did not report a healthy or degraded status.")


def activate(candidate, previous, dump, values, target):
    running = previous.running() if previous else []
    old_removed = candidate_started = False
    up = ("up", "-d", "--no-build", "--pull", "never")
    try:
        if previous:
            print("Stopping the previous deployment ...", flush=True)
            previous.quiesce(running)
            old_removed = True
            # Compose uses a fixed subnet and port. Release them, but keep every old volume.
            previous.compose("down", "--timeout", "60", timeout=180)
        candidate_started = True
        print("Starting PostgreSQL and restoring the database ...", flush=True)
        candidate.compose(*up, "--wait", "--wait-timeout", "60", "postgres", timeout=100)
        candidate.postgres_current()
        dump.seek(0)
        candidate.pg("pg_restore", "--single-transaction", "--exit-on-error", "--no-owner", "--no-acl",
                     stdin=dump)
        public = urlsplit(values.get("SEALFORGE_PUBLIC_URL", "https://localhost"))
        print("Starting Web and checking health ...", flush=True)
        candidate.compose(*up, "--wait", "--wait-timeout", "60", "sealforge-web", timeout=150)
        wait_health("http://172.30.0.3:8080/health", public.hostname)
        print("Starting the signing worker ...", flush=True)
        candidate.compose(*up, "--wait", "--wait-timeout", "60", "sealforge-worker-jsign", timeout=150)
        print("Starting nginx and verifying TLS ...", flush=True)
        candidate.compose(*up, "nginx", timeout=120)
        tls_probe = subprocess.run(
            ["python3", "-I", str(target / "deploy" / "scripts" / "sealforge-tls.py"),
             "--dir", str(target), "probe", "--health"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        require(tls_probe.returncode == 0,
                f"TLS probe failed: {tls_probe.stderr.decode().strip()}")
    except BaseException:
        if candidate_started:
            try:
                candidate.compose("down", "--timeout", "60", timeout=180)
            except (BackupError, OSError, subprocess.SubprocessError):
                raise BackupError(f"Could not stop candidate {candidate.project}. Stop it before starting the old stack.") from None
        if previous and running:
            try:
                if old_removed:
                    previous.compose(*up, "--no-deps", *running, timeout=180)
                else:
                    previous.compose("start", *running, timeout=120)
            except (BackupError, OSError, subprocess.SubprocessError):
                raise BackupError(f"Old volumes are intact, but {previous.project} needs a manual restart.") from None
        raise


def restore(backup, destination, installer, replace, project=None):
    previous = Stack.installed(replace) if replace else None
    if previous:
        previous.validate_container_scope()
    target = Path(destination)
    parent = checked_directory(target.parent)
    require(target != installer and not target.is_relative_to(installer)
            and not (previous and target.is_relative_to(previous.directory)), "Choose a separate deployment directory.")
    if target.exists():
        checked_directory(target)
        require(not any(target.iterdir()), "The restore destination must be empty.")
    require(not target.is_symlink(), "The restore destination cannot be a symbolic link.")
    if project is None:
        project = "sealforge-restored-" + secrets.token_hex(6)
    else:
        require(isinstance(project, str) and re.fullmatch(r"sealforge-restored-[0-9a-f]{12}", project),
                "Invalid restore project name.")
    staging = Path(tempfile.mkdtemp(prefix=".sealforge-restore-", dir=parent))
    paths = {}
    kept = False

    def allocate(root):
        if root not in paths:
            scope, name = root.split("/")
            if scope == "host":
                paths[root] = staging / name
            else:
                volume = f"{project}_{name}"
                require(volume not in docker_text("volume", "ls", "-q").splitlines(),
                        "A restore volume already exists.")
                docker_text("volume", "create", "--label", f"com.docker.compose.project={project}",
                            "--label", f"com.docker.compose.volume={name}", volume)
                created.append(volume)
                resolved = volume_path(project, name)
                require(not any(resolved.iterdir()), "A restore volume is not empty.")
                paths[root] = resolved
        return paths[root]

    created = []
    try:
        def validate_manifest(manifest):
            require(manifest["arch"] == platform.machine(),
                    "Restore requires the original host architecture.")

        compose = {}
        print("Verifying and decrypting the backup ...", flush=True)
        with tempfile.TemporaryFile(dir=parent) as dump:
            dump_limit = max(0, shutil.disk_usage(parent).free - (64 * 1024 * 1024))
            with decrypted(backup) as archive:
                manifest, values = read_archive(
                    archive, allocate, dump, restore_mode=True,
                    dump_limit=dump_limit, manifest_validator=validate_manifest,
                    restore_reserve=64 * 1024 * 1024,
                    dump_free_bytes=lambda: shutil.disk_usage(parent).free,
                    compose_out=compose)
            require(set(compose) == set(manifest["compose"]), "Backup Compose recipe is incomplete.")
            if compose != compose_contents(installer, tuple(compose)):
                print("This backup uses a different Compose recipe than this installer.")
                print("Restore uses the recipe stored in the backup. Restore only backups you trust.")
            require(values.get("POSTGRES_USER") and values.get("POSTGRES_PASSWORD") and values.get("WORKER_DB_PASSWORD"),
                    "Database credentials are missing from the backup.")
            port = values.get("SEALFORGE_HTTPS_PORT", "443")
            public = urlsplit(values.get("SEALFORGE_PUBLIC_URL", "https://localhost"))
            require(port.isascii() and port.isdigit() and len(port) <= 5 and 1 <= int(port) <= 65535
                    and public.scheme == "https" and public.hostname, "Invalid HTTPS settings.")
            candidate = Stack(target, project, manifest["source"], manifest["usb"])
            print(f"Verified archive for {manifest['project']}. Restore to {target} ({project}).")
            if previous:
                print(f"Replace {previous.project}? Its directory and volumes will be kept.")
            print("Use only backups you trust. Review restored users, API clients and signing permissions.")
            with open("/dev/tty", "r", encoding="utf-8") as tty:
                print("Type RESTORE to continue: ", end="", flush=True)
                require(tty.readline().strip() == "RESTORE", "Restore cancelled.")
            print("Staging the restored deployment ...", flush=True)
            copy_installer(installer, staging)
            install_recipe(staging, compose)
            write_deployment(staging, candidate, values)
            # Prepare TLS boundary on staging before rename.
            print("Preparing the TLS store ...", flush=True)
            tls_prepare = subprocess.run(
                ["python3", "-I", str(staging / "deploy" / "scripts" / "sealforge-tls.py"),
                 "--dir", str(staging), "prepare"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            require(tls_prepare.returncode == 0,
                    f"TLS prepare failed: {tls_prepare.stderr.decode().strip()}")
            # rename refuses a non-empty destination. Do not replace deployment files one by one.
            staging.rename(target)
            kept = True
            print("Preparing application images ...", flush=True)
            prepare_images(candidate, values)
            print("Validating the PostgreSQL archive ...", flush=True)
            dump.seek(0)
            dump.flush()
            result = docker("run", "--rm", "--network", "none", "--pull", "never", "-i",
                            "postgres:18-alpine", "pg_restore", "--list",
                            stdin=dump, stdout=subprocess.DEVNULL, timeout=30)
            require(result.returncode == 0, "PostgreSQL archive validation failed.")
            activate(candidate, previous, dump, values, target)
            print(f"Restored SealForge at {target}. Start the manager with --dir {target}.")
    finally:
        if not kept:
            try:
                for volume in created:
                    try:
                        result = docker("volume", "rm", volume, timeout=30)
                        if result.returncode:
                            raise BackupError("Docker refused volume removal.")
                    except (BackupError, OSError, subprocess.SubprocessError):
                        print(f"Could not remove new restore volume {volume}.", file=sys.stderr)
            finally:
                shutil.rmtree(staging)


def installer_root():
    """The release root: this helper lives in <root>/tui."""
    return Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "verify", "restore"))
    parser.add_argument("archive")
    parser.add_argument("--directory")
    parser.add_argument("--replace")
    parser.add_argument("--project")
    parser.add_argument("--passphrase-fd", type=int)
    args = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() == 0 and platform.system() == "Linux", "Run the TUI as root on Linux.")
    require(shutil.which("age"), "Install age from the host package manager, then retry.")
    installer = installer_root()
    if args.action == "verify":
        with decrypted(args.archive) as archive:
            manifest, _ = read_archive(archive)
        print(f"Verified SealForge system backup for {manifest['project']} ({manifest['arch']}).")
    else:
        require(args.directory, "Select a deployment directory.")
        require(os.environ.get("DOCKER_HOST") in (None, "", DOCKER_SOCKET)
                and os.environ.get("DOCKER_CONTEXT") in (None, "", "default")
                and subprocess.check_output(["docker", "context", "show"], timeout=10).strip() == b"default",
                "System backup requires local Docker Engine.")
        if args.action == "create":
            create(args.directory, args.archive, args.passphrase_fd)
        else:
            restore(args.archive, args.directory, installer, args.replace, args.project)


def interrupt(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    try:
        main()
    except BackupError as error:
        sys.exit(f"System backup: {error}")
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError, KeyboardInterrupt):
        sys.exit("System backup: cancelled, unreadable archive, or a host operation failed.")
