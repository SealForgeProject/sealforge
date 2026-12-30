#!/usr/bin/env python3
"""SealForge host-owned TLS certificate store.

    tls/active/{fullchain.pem,key.pem,instance.conf[,ca.pem]}
    tls/pending/{key.pem,request.csr}
    tls/previous/{fullchain.pem,key.pem[,ca.pem]}
    tls/.lock

Nginx mounts tls/active.  instance.conf is rendered from settings and is never
read back; restore-style stores may omit it.  Standard library plus host openssl.
"""

import argparse, binascii, contextlib, datetime, email.utils, fcntl, hashlib
import http.client, ipaddress, json, os, re, shutil, socket, ssl, stat
import subprocess, sys, tempfile, time
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_URL = "https://sealforge.example.com"
DEFAULT_PORT, DEFAULT_UPLOAD, DEFAULT_PROJECT = 443, 1024, "sealforge"
UPLOAD_EXTRA, MAX_FILE = 5, 1024 * 1024
PROBE_DEADLINE, PROBE_INTERVAL = 60.0, 1.0
SSL_TIMEOUT, DOCKER_TIMEOUT, COMPOSE_TIMEOUT = 30, 30, 180
ENV_KEYS = {"SEALFORGE_PUBLIC_URL", "SEALFORGE_HTTPS_PORT",
            "SEALFORGE_MAX_UPLOAD_SIZE", "PKCS11_DIR", "TRUST_DIR"}
SCRUB_PREFIXES = ("COMPOSE_", "DOCKER_", "SEALFORGE_", "PKCS11", "TRUST_",
                  "POSTGRES", "DATABASE")
SCRUB_KEYS = {"DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD"}
READ_ONLY_COMMANDS = {"validate", "status", "probe"}
AMBIGUOUS_PATH_CHARS = "$`;'\""
ACTIVE_FILES = {"fullchain.pem", "key.pem", "instance.conf", "ca.pem"}
PENDING_FILES = {"key.pem", "request.csr"}
STAGE = ".stage-"
PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----", re.S)
KEY_RE = re.compile(rb"^-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----\s*(.*?)\s*-----END \1-----\s*$", re.S)
CSR_RE = re.compile(rb"^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----\s*(.*?)\s*-----END (?:NEW )?CERTIFICATE REQUEST-----\s*$", re.S)
DNS_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
ENV_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
SAN_RE = r"X509v3 Subject Alternative Name:[^\n]*\n\s*([^\n]+)"


class TlsError(Exception):
    pass
def _fail(message):
    raise TlsError(message)


class Settings:
    def __init__(self, directory, url, host, is_ip, server, header, url_port, port,
                 upload, project, source, usb):
        self.directory, self.url, self.host, self.is_ip = directory, url, host, is_ip
        self.server_name, self.host_header, self.url_port = server, header, url_port
        self.https_port, self.upload, self.project = port, upload, project
        self.source, self.usb = source, usb
        self.root = directory / "tls" if directory is not None else None
        self.active = self.root / "active" if self.root else None
        self.pending = self.root / "pending" if self.root else None
        self.previous = self.root / "previous" if self.root else None
        self.lock = self.root / ".lock" if self.root else None
    @property
    def body_mib(self):
        return self.upload + UPLOAD_EXTRA
    @property
    def compose_files(self):
        files = [self.directory / "docker-compose.yml"]
        if self.source == "hub":
            files.append(self.directory / "docker-compose.prod.yml")
        if self.usb:
            files.append(self.directory / "docker-compose.usb.yml")
        return files


class Pair:
    def __init__(self, leaf_der, info, trust):
        self.leaf_der, self.info, self.trust = leaf_der, info, trust
    @property
    def fingerprint(self):
        return self.info["fingerprint"]


# --- safe file access -----------------------------------------------------
def _read(path, label, secret=False, limit=MAX_FILE):
    path = Path(path)
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        _fail(f"{label} cannot be read: {path} ({exc.strerror or exc})")
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit
                or (os.geteuid() == 0 and info.st_uid != 0)):
            _fail(f"{label} is not a trusted regular file: {path}")
        if info.st_mode & (0o077 if secret else 0o022):
            _fail(f"{label} has unsafe permissions ({stat.S_IMODE(info.st_mode):04o}): {path}")
        chunks = []
        while chunk := os.read(fd, 65536):
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        _fail(f"{label} cannot be read: {path} ({exc.strerror or exc})")
    finally:
        os.close(fd)
def _dir(path, label):
    path = Path(path)
    try:
        info = os.lstat(path)
    except OSError as exc:
        _fail(f"{label} is missing: {path} ({exc.strerror or exc})")
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_mode & 0o077 or (os.geteuid() == 0 and info.st_uid != 0)):
        _fail(f"{label} must be a private root-owned directory: {path}")
def _write(path, data, mode, replace=False):
    path = Path(path)
    temporary = None
    if replace:
        try:
            fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
        except OSError as exc:
            _fail(f"cannot create {path}: {exc.strerror or exc}")
    else:
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), mode)
        except OSError as exc:
            _fail(f"cannot create {path}: {exc.strerror or exc}")
    try:
        os.fchmod(fd, mode)
        offset = 0
        while offset < len(data):
            offset += os.write(fd, data[offset:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if replace:
            os.replace(temporary, str(path))
    except OSError as exc:
        _fail(f"cannot write {path}: {exc.strerror or exc}")
    finally:
        if fd >= 0:
            os.close(fd)
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)
def _rename(source, destination):
    try:
        os.rename(str(source), str(destination))
    except OSError as exc:
        _fail(f"cannot move {source} to {destination}: {exc.strerror or exc}")
def _fsync(path):
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass
def _rmtree(path):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        _fail(f"refusing to remove a non-directory store entry: {path}")
    try:
        shutil.rmtree(str(path))
    except OSError as exc:
        _fail(f"cannot remove {path}: {exc.strerror or exc}")
def _entries(path):
    try:
        with os.scandir(str(path)) as iterator:
            return sorted(iterator, key=lambda item: item.name)
    except OSError as exc:
        _fail(f"cannot read {path}: {exc.strerror or exc}")
def _ancestors(directory):
    if os.geteuid() != 0:
        return
    current = Path(os.path.abspath(str(directory)))
    while True:
        info = os.lstat(current)
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != 0 or info.st_mode & 0o022):
            _fail(f"deployment path is not a trusted root-owned directory: {current}")
        if current == current.parent:
            return
        current = current.parent


# --- settings -------------------------------------------------------------
def _env(directory):
    path = Path(directory) / ".env"
    if not path.exists():
        return {}
    try:
        text = _read(path, "deployment .env").decode()
    except UnicodeDecodeError:
        _fail("deployment .env is not valid UTF-8")
    values = {}
    for raw in text.splitlines():
        line = raw.strip()
        line = line[7:].lstrip() if line.startswith("export ") else line
        match = ENV_RE.match(line)
        if match and match.group(1) in ENV_KEYS:
            value = match.group(2).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            values[match.group(1)] = value
    return values
def _origin(raw):
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        _fail("public URL must be a non-empty https:// origin without whitespace")
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in raw) or "\\" in raw:
        _fail("public URL contains unsafe characters")
    try:
        parts = urlsplit(raw)
    except ValueError:
        _fail("public URL cannot be parsed")
    if (parts.scheme.lower() != "https" or parts.username is not None
            or parts.password is not None or "@" in parts.netloc or parts.query
            or parts.fragment or parts.path not in ("", "/")):
        _fail("public URL must be a clean https:// origin")
    if not parts.netloc or parts.netloc.endswith(":"):
        _fail("public URL does not contain a valid host and port")
    try:
        port = parts.port
    except ValueError:
        _fail("public URL has an invalid port")
    if port is not None and not 1 <= port <= 65535:
        _fail("public URL port must be between 1 and 65535")
    host = (parts.hostname or "").lower()
    if not host:
        _fail("public URL does not contain a host")
    if "%" in host:
        _fail("IPv6 zone identifiers are not supported")
    if ":" in host:
        if not parts.netloc.startswith("["):
            _fail("IPv6 public URL hosts must be enclosed in brackets")
        try:
            host = ipaddress.IPv6Address(host).compressed
        except ValueError:
            _fail("public URL contains an invalid IPv6 address")
        server, is_ip = f"[{host}]", True
    else:
        try:
            host, is_ip, server = str(ipaddress.IPv4Address(host)), True, None
        except ValueError:
            if len(host) > 253 or host.endswith(".") or ".." in host:
                _fail(f"public URL host is not a valid DNS name: {host}")
            if any(not DNS_RE.match(label) for label in host.split(".")):
                _fail(f"public URL host is not a valid DNS name: {host}")
            is_ip, server = False, host
        server = server or host
    suffix = "" if port in (None, 443) else f":{port}"
    return f"https://{server}{suffix}", host, is_ip, server, server + suffix, port
def _integer(raw, label, minimum, maximum):
    text = str(raw).strip()
    if not re.match(r"^[0-9]{1,5}$", text) or not minimum <= int(text) <= maximum:
        _fail(f"{label} must be an integer from {minimum} to {maximum}")
    return int(text)
def _canonical(path):
    return Path(os.path.realpath(str(path)))
def _deployment_path(directory, value, key):
    if (not value or any(c in value for c in AMBIGUOUS_PATH_CHARS)
            or any(ord(c) < 0x20 or ord(c) == 0x7f for c in value)):
        _fail(f"{key} contains an ambiguous or unsafe path value")
    path = Path(value)
    return _canonical(path if path.is_absolute() else directory / path)
def _settings(args):
    supplied = getattr(args, "dir", None)
    read_only = args.command in READ_ONLY_COMMANDS or bool(getattr(args, "check", False))
    if supplied is None and args.command == "validate":
        directory, env = None, {}
    else:
        raw = supplied or os.getcwd()
        if not os.path.isabs(raw):
            _fail("--dir must be an absolute path")
        directory = Path(os.path.abspath(raw))
        if not directory.is_dir():
            _fail(f"deployment directory does not exist: {directory}")
        if directory == Path("/") and not read_only:
            _fail("refusing to use the filesystem root as a deployment directory")
        _ancestors(directory)
        env = _env(directory)
    url, host, is_ip, server, header, url_port = _origin(
        getattr(args, "public_url", None) or env.get("SEALFORGE_PUBLIC_URL") or DEFAULT_URL)
    port = _integer(getattr(args, "https_port", None) or env.get("SEALFORGE_HTTPS_PORT")
                    or DEFAULT_PORT, "HTTPS port", 1, 65535)
    upload = _integer(getattr(args, "upload_mib", None) or env.get("SEALFORGE_MAX_UPLOAD_SIZE")
                      or DEFAULT_UPLOAD, "upload limit", 1, 4096)
    project = getattr(args, "project_name", None) or DEFAULT_PROJECT
    if not PROJECT_RE.match(project):
        _fail("project name must be lowercase letters, digits, underscore or hyphen")
    source = getattr(args, "source", None) or "local"
    if source not in ("local", "hub"):
        _fail("--source must be local or hub")
    settings = Settings(directory, url, host, is_ip, server, header, url_port, port,
                        upload, project, source, bool(getattr(args, "usb", False)))
    if directory is not None:
        store = _canonical(settings.root)
        for key, default in (("PKCS11_DIR", "./pkcs11"), ("TRUST_DIR", "./trust")):
            other = _deployment_path(directory, env.get(key) or default, key)
            try:
                common = os.path.commonpath([str(store), str(other)])
            except ValueError:
                continue
            if common in (str(store), str(other)):
                _fail(f"the TLS store must not overlap {key} ({other})")
    return settings
def _conf(settings):
    return f"server_name {settings.server_name};\nclient_max_body_size {settings.body_mib}m;\n".encode()


# --- openssl --------------------------------------------------------------
def _ssl(args, data=None, check=True):
    options = {"stdin": subprocess.DEVNULL} if data is None else {"input": data}
    try:
        result = subprocess.run(["openssl"] + list(args), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=SSL_TIMEOUT,
                                env=dict(os.environ, LC_ALL="C", LANG="C"), **options)
    except FileNotFoundError:
        _fail("openssl is required but was not found on PATH")
    except subprocess.TimeoutExpired:
        _fail("openssl timed out")
    if check and result.returncode != 0:
        _fail(f"openssl {args[0]} failed (exit {result.returncode})")
    return result
def _certs(data, label):
    if not data.strip():
        _fail(f"{label} is empty")
    chain, position = [], 0
    for match in PEM_RE.finditer(data):
        if data[position:match.start()].strip() or match.group(1) != b"CERTIFICATE":
            _fail(f"{label} must contain only an ordered PEM certificate chain")
        try:
            der = ssl.PEM_cert_to_DER_cert(match.group(0).decode("ascii"))
        except (ValueError, binascii.Error, UnicodeDecodeError):
            _fail(f"{label} contains invalid certificate data")
        if not der:
            _fail(f"{label} contains an empty certificate")
        chain.append(ssl.DER_cert_to_PEM_cert(der).encode())
        position = match.end()
    if data[position:].strip():
        _fail(f"{label} contains trailing non-certificate content")
    if not chain:
        _fail(f"{label} does not contain a PEM certificate")
    return chain
def _date(value):
    try:
        parsed = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        parsed = None
    if parsed is None:
        _fail("certificate has an unparsable date")
    utc = datetime.timezone.utc
    return (parsed.replace(tzinfo=utc) if parsed.tzinfo is None else parsed).astimezone(utc)
def _field(text, pattern):
    match = re.search(pattern, text, re.MULTILINE)
    return match.group(1).strip() if match else ""
def _info(pem):
    text = _ssl(["x509", "-noout", "-text"], data=pem).stdout.decode("utf-8", "replace")
    san = re.search(SAN_RE, text)
    basic = re.search(r"X509v3 Basic Constraints:[^\n]*\n\s*([^\n]+)", text)
    usage = re.search(r"X509v3 Key Usage:[^\n]*\n\s*([^\n]+)", text)
    try:
        der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        _fail("certificate cannot be decoded")
    subject = _field(text, r"^\s*Subject:\s*(.*)$")
    issuer = _field(text, r"^\s*Issuer:\s*(.*)$")
    return {"subject": subject, "issuer": issuer,
            "not_after": _date(_field(text, r"^\s*Not After\s*:\s*(.*)$")),
            "san": san.group(1).strip() if san else "",
            "ca": "CA:TRUE" in (basic.group(1) if basic else ""),
            "usage": usage.group(1).strip() if usage else "",
            "self_signed": bool(subject) and subject == issuer,
            "fingerprint": hashlib.sha256(der).hexdigest().upper()}
def _sans(text):
    entries = []
    for part in re.split(r",\s*", text):
        if part.startswith("DNS:"):
            entries.append(("DNS", part[4:].strip().lower()))
        elif part.startswith(("IP Address:", "IPAddress:")):
            entries.append(("IP", part.split(":", 1)[1].strip()))
    return entries
def _matches(info, host, is_ip):
    entries = _sans(info["san"])
    if is_ip:
        expected = ipaddress.ip_address(host)
        for kind, value in entries:
            try:
                if kind == "IP" and ipaddress.ip_address(value) == expected:
                    return True
            except ValueError:
                pass
        return False
    for kind, value in entries:
        if kind == "DNS" and value == host:
            return True
        if kind == "DNS" and value.startswith("*.") and value.count("*") == 1:
            suffix = value[2:]
            prefix = host[: -(len(suffix) + 1)]
            if suffix.count(".") >= 1 and host.endswith("." + suffix) and prefix and "." not in prefix:
                return True
    return False
def _verify(leaf, chain, host, is_ip, mode, anchor=None):
    with tempfile.TemporaryDirectory(prefix="sealforge-tls-") as temporary:
        directory = Path(temporary)
        path = directory / "leaf.pem"
        path.write_bytes(leaf)
        args = ["verify"]
        if mode in ("self", "explicit", "system"):
            args += ["-purpose", "sslserver"]
            args += ["-verify_ip", host] if is_ip else ["-verify_hostname", host]
        if mode == "partial":
            trusted = directory / "trusted.pem"
            trusted.write_bytes(anchor)
            args += ["-no-CAfile", "-no-CApath", "-no-CAstore", "-partial_chain",
                     "-trusted", str(trusted)]
        elif mode in ("explicit", "system"):
            if mode == "explicit":
                trusted = directory / "trusted.pem"
                trusted.write_bytes(anchor)
                args += ["-no-CAfile", "-no-CApath", "-no-CAstore", "-trusted", str(trusted)]
            if chain:
                bundle = directory / "chain.pem"
                bundle.write_bytes(chain)
                args += ["-untrusted", str(bundle)]
        if mode in ("self", "chain"):
            args += ["-no-CApath", "-no-CAstore", "-CAfile", str(path), "-check_ss_sig"]
        return _ssl(args + [str(path)], check=False).returncode == 0
def _check_key(data, label):
    if not KEY_RE.match(data.strip()):
        _fail(f"{label} is not a single PEM private key")
    if b"ENCRYPTED" in data.strip().splitlines()[0]:
        _fail(f"{label} is encrypted; decrypt it first")
    _ssl(["pkey", "-noout", "-check", "-passin", "pass:"], data=data)
def _cert_public(pem):
    return _ssl(["pkey", "-pubin", "-outform", "DER"],
                data=_ssl(["x509", "-noout", "-pubkey"], data=pem).stdout).stdout
def _key_public(data):
    return _ssl(["pkey", "-pubout", "-outform", "DER"], data=data).stdout
def _pair(cert, key, settings, ca, label):
    chain = _certs(cert, label)
    ca_chain = _certs(ca, f"{label} CA") if ca else None
    if ca_chain:
        for pem in ca_chain:
            info = _info(pem)
            if (not info["ca"] or (info["usage"] and "Certificate Sign" not in info["usage"])
                    or info["not_after"] <= datetime.datetime.now(datetime.timezone.utc)):
                _fail(f"{label} CA is not a usable CA certificate")
    _check_key(key, label)
    if _cert_public(chain[0]) != _key_public(key):
        _fail(f"{label} and private key do not match")
    seen, infos = set(), []
    for pem in chain:
        info = _info(pem)
        der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
        if der in seen:
            _fail(f"{label} contains a duplicate certificate")
        seen.add(der)
        infos.append(info)
    for index in range(len(chain) - 1):
        if not _verify(chain[index], None, "", False, "partial", chain[index + 1]):
            _fail(f"{label} is not ordered leaf first or is missing an intermediate")
    for pem, info in zip(chain[1:], infos[1:]):
        if info["self_signed"] and not _verify(pem, None, "", False, "chain"):
            _fail(f"{label} contains a certificate with an invalid self-signature")
    if not _matches(infos[0], settings.host, settings.is_ip):
        _fail(f"{label} subjectAltName does not match the public host '{settings.host}'")
    intermediates = b"".join(chain[1:])
    if ca_chain:
        if not _verify(chain[0], intermediates, settings.host, settings.is_ip,
                       "explicit", b"".join(ca_chain)):
            _fail(f"{label} does not verify against the supplied CA")
        trust = "private CA"
    elif infos[0]["self_signed"]:
        if not _verify(chain[0], None, settings.host, settings.is_ip, "self"):
            _fail(f"{label} self-signature, host or usage verification failed")
        trust = "self-signed"
    else:
        if not _verify(chain[0], intermediates, settings.host, settings.is_ip, "system"):
            _fail(f"{label} is not trusted by the system anchors; supply --ca for a private root")
        trust = "system CA"
    return Pair(ssl.PEM_cert_to_DER_cert(chain[0].decode("ascii")), infos[0], trust)
def _check_csr(data, key, settings, label):
    if not CSR_RE.match(data.strip()):
        _fail(f"{label} is not a single PEM certificate request")
    if _ssl(["req", "-noout", "-verify"], data=data, check=False).returncode != 0:
        _fail(f"{label} signature is invalid")
    public = _ssl(["req", "-noout", "-pubkey"], data=data).stdout
    if _ssl(["pkey", "-pubin", "-outform", "DER"], data=public).stdout != _key_public(key):
        _fail(f"{label} does not match the pending private key")
    text = _ssl(["req", "-noout", "-text"], data=data).stdout.decode("utf-8", "replace")
    san = re.search(SAN_RE, text)
    info = {"san": san.group(1).strip() if san else ""}
    if not _matches(info, settings.host, settings.is_ip):
        _fail(f"{label} subjectAltName does not match the public host")


# --- store ----------------------------------------------------------------
def _check_store(settings):
    _dir(settings.root, "TLS store")
    for entry in _entries(settings.root):
        if entry.name == ".lock":
            _read(settings.lock, "TLS store lock", secret=True)
        elif entry.name in ("active", "pending", "previous"):
            _dir(Path(entry.path), f"tls/{entry.name}")
        elif entry.name.startswith(STAGE):
            _dir(Path(entry.path), "TLS staging directory")
        else:
            _fail(f"unexpected entry in the TLS store: {Path(entry.path)}")
def _read_pair(settings, directory, label):
    directory = Path(directory)
    ca = directory / "ca.pem"
    return _pair(_read(directory / "fullchain.pem", label),
                 _read(directory / "key.pem", f"{label} private key", secret=True),
                 settings, _read(ca, f"{label} CA") if ca.exists() else None, label)
def _active(settings):
    _check_store(settings)
    _dir(settings.active, "tls/active")
    names = set()
    for entry in _entries(settings.active):
        if entry.name not in ACTIVE_FILES:
            _fail(f"unexpected entry in tls/active: {Path(entry.path)}")
        names.add(entry.name)
    if not {"fullchain.pem", "key.pem"} <= names:
        _fail("tls/active is missing fullchain.pem or key.pem")
    return _read_pair(settings, settings.active, "active TLS certificate")
def _previous(settings):
    _dir(settings.previous, "tls/previous")
    entries = _entries(settings.previous)
    for entry in entries:
        if entry.name not in ("fullchain.pem", "key.pem", "ca.pem", "instance.conf"):
            _fail(f"unexpected entry in tls/previous: {Path(entry.path)}")
    if not {"fullchain.pem", "key.pem"} <= {entry.name for entry in entries}:
        _fail("tls/previous is missing fullchain.pem or key.pem")
    # instance.conf in a preserved pair is derived output from an older deploy:
    # validate the PEM against effective settings and re-render the file before nginx starts.
    return _read_pair(settings, settings.previous, "previous TLS certificate")
def _clean_stages(settings):
    try:
        _read_pair(settings, settings.active, "active TLS certificate")
    except TlsError:
        return
    for entry in _entries(settings.root):
        if entry.name.startswith(STAGE):
            _rmtree(Path(entry.path))
def _new_stage(settings):
    path = Path(tempfile.mkdtemp(prefix=STAGE, dir=str(settings.root)))
    os.chmod(path, 0o700)
    return path
@contextlib.contextmanager
def _locked(settings, create):
    if create and not settings.root.exists():
        try:
            os.mkdir(str(settings.root), 0o700)
        except OSError as exc:
            _fail(f"cannot create the TLS store: {exc.strerror or exc}")
    _dir(settings.root, "TLS store")
    try:
        fd = os.open(str(settings.lock), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as exc:
        _fail(f"cannot open the TLS store lock: {exc.strerror or exc}")
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077
                or (os.geteuid() == 0 and info.st_uid != 0)):
            _fail("the TLS store lock is not a private root-owned regular file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


# --- compose and probe ----------------------------------------------------
def _docker_env():
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(SCRUB_PREFIXES) and key not in SCRUB_KEYS}
    env["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    return env
def _run(command, settings, timeout, label):
    try:
        result = subprocess.run(command, cwd=str(settings.directory), env=_docker_env(),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=timeout)
    except FileNotFoundError:
        _fail("docker is required but was not found on PATH")
    except subprocess.TimeoutExpired:
        _fail(f"{label} timed out")
    if result.returncode != 0:
        _fail(f"{label} failed (exit {result.returncode})")
    return result
def _docker(settings, args):
    return _run(["docker"] + list(args), settings, DOCKER_TIMEOUT, "docker command")
def _compose_file(path):
    try:
        info = os.lstat(path)
    except OSError:
        _fail(f"required Compose file is missing: {path}")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _fail(f"Compose file must be a regular non-symlink file: {path}")
    if info.st_mode & 0o022:
        _fail(f"Compose file has unsafe permissions ({stat.S_IMODE(info.st_mode):04o}): {path}")
    if os.geteuid() == 0 and info.st_uid != 0:
        _fail(f"Compose file is not owned by root: {path}")
def _compose(settings, args):
    for path in settings.compose_files:
        _compose_file(path)
    command = ["docker", "compose", "--project-directory", str(settings.directory), "-p", settings.project]
    if (settings.directory / ".env").is_file():
        command += ["--env-file", str(settings.directory / ".env")]
    for path in settings.compose_files:
        command += ["-f", str(path)]
    return _run(command + list(args), settings, COMPOSE_TIMEOUT, f"docker compose {args[0]}")
def _recipe(settings):
    for path in settings.compose_files:
        _compose_file(path)
    ids = _docker(settings, ["ps", "-a", "--filter",
                             f"label=com.docker.compose.project={settings.project}",
                             "--format", "{{.ID}}"]).stdout.decode().split()
    if not ids:
        return
    expected = os.path.abspath(str(settings.directory))
    files = [os.path.abspath(str(path)) for path in settings.compose_files]
    for line in _docker(settings, ["inspect", "--format", "{{json .Config.Labels}}"]
                        + ids).stdout.decode().splitlines():
        if not line.strip():
            continue
        try:
            labels = json.loads(line)
            actual = [os.path.abspath(item.strip())
                      for item in labels["com.docker.compose.project.config_files"].split(",")
                      if item.strip()]
            working = os.path.abspath(labels["com.docker.compose.project.working_dir"])
        except (ValueError, KeyError, TypeError, AttributeError):
            _fail("cannot read the existing Compose project recipe labels")
        if (labels.get("com.docker.compose.project") != settings.project
                or working != expected or actual != files):
            _fail(f"Compose project {settings.project} runs from a different deployment recipe; "
                  "stop it explicitly")
def _stop(settings):
    _compose(settings, ["stop", "nginx"])
def _start(settings):
    _compose(settings, ["up", "-d", "--no-deps", "--force-recreate", "--no-build",
                        "--pull", "never", "nginx"])
def _stop_best_effort(settings):
    try:
        _stop(settings)
        return True
    except TlsError:
        return False
def _stop_note(stopped):
    return "nginx was stopped" if stopped else "nginx may still be running (stop failed)"
def _context(settings, trust):
    if trust == "system CA":
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(settings.active / (
            "ca.pem" if trust == "private CA" else "fullchain.pem")))
    context.check_hostname, context.verify_mode = True, ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context
def health_status_acceptable(status):
    """The public endpoint reports degraded as Warning; only failures reject."""
    return status in ("Healthy", "Degraded", "Warning")


def _probe_once(settings, host, leaf, trust, health):
    try:
        raw = socket.create_connection(("127.0.0.1", settings.https_port), timeout=5)
    except OSError as exc:
        _fail(f"cannot connect to 127.0.0.1:{settings.https_port} ({exc.strerror or exc})")
    tls = None
    try:
        tls = _context(settings, trust).wrap_socket(raw, server_hostname=host)
        peer = tls.getpeercert(binary_form=True)
        if not peer or hashlib.sha256(peer).digest() != hashlib.sha256(leaf).digest():
            _fail("the proxy presented a certificate that is not the active leaf")
        if not health:
            return None
        tls.sendall((f"GET /health HTTP/1.1\r\nHost: {settings.host_header}\r\n"
                     "Connection: close\r\nUser-Agent: sealforge-tls/1\r\n\r\n").encode())
        response = http.client.HTTPResponse(tls, method="GET")
        response.begin()
        if response.status != 200:
            _fail(f"health endpoint returned HTTP {response.status}")
        body = response.read(65537)
        if len(body) > 65536:
            _fail("health response is too large")
        try:
            status = json.loads(body.decode()).get("status")
        except (UnicodeDecodeError, ValueError, AttributeError):
            _fail("health endpoint did not return a JSON object")
        if not health_status_acceptable(status):
            _fail(f"health endpoint reported status {status!r}")
        return status
    except (ssl.SSLError, OSError, http.client.HTTPException, ValueError) as exc:
        _fail(f"TLS verification failed: {exc}")
    finally:
        (tls or raw).close()
def _probe(settings, host, leaf, trust, health=False):
    deadline = time.monotonic() + PROBE_DEADLINE
    while True:
        try:
            return _probe_once(settings, host, leaf, trust, health)
        except TlsError as exc:
            last = exc
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _fail(f"TLS endpoint verification failed after {PROBE_DEADLINE:.0f}s: {last}")
        time.sleep(min(PROBE_INTERVAL, remaining))


# --- transactions ---------------------------------------------------------
def _stage_pair(settings, cert, key, ca, label):
    stage = _new_stage(settings)
    try:
        _write(stage / "fullchain.pem", cert, 0o644)
        _write(stage / "key.pem", key, 0o600)
        _write(stage / "instance.conf", _conf(settings), 0o644)
        if ca is not None:
            _write(stage / "ca.pem", ca, 0o644)
        return stage, _pair(cert, key, settings, ca, label)
    except TlsError:
        _rmtree(stage)
        raise
def _stage_csr(settings):
    stage = _new_stage(settings)
    try:
        san = ("IP:" if settings.is_ip else "DNS:") + settings.host
        result = _ssl(["req", "-new", "-newkey", "rsa:3072", "-sha256", "-nodes",
                       "-keyout", str(stage / "key.pem"), "-out", str(stage / "request.csr"),
                       "-subj", f"/CN={settings.host}", "-addext", f"subjectAltName={san}"],
                      check=False)
        if result.returncode != 0:
            _fail(f"CSR generation failed (exit {result.returncode})")
        os.chmod(stage / "key.pem", 0o600)
        os.chmod(stage / "request.csr", 0o644)
        key = _read(stage / "key.pem", "pending private key", secret=True)
        _check_csr(_read(stage / "request.csr", "pending CSR"), key, settings, "pending CSR")
        return stage
    except TlsError:
        _rmtree(stage)
        raise
def _restore(settings, cause):
    if not settings.previous.exists():
        stopped = _stop_best_effort(settings)
        _fail(f"new TLS certificate failed verification ({cause}); {_stop_note(stopped)} and "
              f"no previous pair exists; recoverable files remain in {settings.active}")
    failed = _new_stage(settings)
    try:
        _rename(settings.active, failed / "failed")
        _rename(settings.previous, settings.active)
    except TlsError as exc:
        stopped = _stop_best_effort(settings)
        _fail(f"new TLS certificate failed verification ({cause}); the previous pair could "
              f"not be restored ({exc}); {_stop_note(stopped)}; recoverable files remain in "
              f"{settings.active} and {failed}")
    try:
        previous = _read_pair(settings, settings.active, "previous TLS certificate")
        _write(settings.active / "instance.conf", _conf(settings), 0o644, replace=True)
        _fsync(settings.active)
        _start(settings)
        _probe(settings, settings.host, previous.leaf_der, previous.trust)
    except TlsError as exc:
        stopped = _stop_best_effort(settings)
        _fail(f"new TLS certificate failed verification ({cause}); the previous pair was "
              f"restored but could not be verified or started ({exc}); {_stop_note(stopped)}; "
              f"recoverable files remain in {settings.active} and {failed}")
    _rmtree(failed)
    _fail(f"new TLS certificate failed verification ({cause}); the previous certificate "
          "was restored and verified")
def _publish(settings, stage, pair, pending=False):
    _recipe(settings)
    rotate = settings.active.exists() or settings.active.is_symlink()
    _stop(settings)
    if rotate and settings.previous.exists():
        _rmtree(settings.previous)
    if rotate:
        _rename(settings.active, settings.previous)
    try:
        _rename(stage, settings.active)
    except TlsError as exc:
        if not rotate:
            _fail(f"could not install the initial TLS pair ({exc}); recoverable files remain "
                  f"in {stage}")
        try:
            _rename(settings.previous, settings.active)
        except TlsError as restore_exc:
            _fail(f"could not switch to the new TLS pair ({exc}) and the former pair could "
                  f"not be moved back ({restore_exc}); recoverable files remain in "
                  f"{settings.active}, {settings.previous} and {stage}")
        try:
            restored = _read_pair(settings, settings.active, "active TLS certificate")
            _write(settings.active / "instance.conf", _conf(settings), 0o644, replace=True)
            _fsync(settings.active)
            _start(settings)
            _probe(settings, settings.host, restored.leaf_der, restored.trust)
        except TlsError as recovery:
            stopped = _stop_best_effort(settings)
            _fail(f"could not switch to the new TLS pair ({exc}); the former pair was moved "
                  f"back but could not be verified or started ({recovery}); {_stop_note(stopped)}; "
                  f"recoverable files remain in {settings.active} and {stage}")
        _fail(f"could not switch to the new TLS pair ({exc}); the former certificate remains "
              f"active and verified; the candidate remains in {stage}")
    _fsync(settings.root)
    try:
        _start(settings)
        _probe(settings, settings.host, pair.leaf_der, pair.trust)
    except TlsError as exc:
        _restore(settings, exc)
    if pending:
        _rmtree(settings.pending)
    return pair.fingerprint
def _rollback(settings):
    pair = _previous(settings)
    _recipe(settings)
    try:
        _stop(settings)
    except TlsError as exc:
        _fail(f"could not stop nginx before rollback ({exc}); no TLS files were replaced")
    saved = _new_stage(settings)
    moved = False
    try:
        if settings.active.exists() or settings.active.is_symlink():
            _rename(settings.active, saved / "active")
            moved = True
        _rename(settings.previous, settings.active)
    except TlsError as exc:
        try:
            if moved and (saved / "active").exists():
                _rename(saved / "active", settings.active)
        except TlsError:
            pass
        stopped = _stop_best_effort(settings)
        _fail(f"the previous pair could not be activated ({exc}); {_stop_note(stopped)}; "
              f"recoverable files remain in {settings.active} and {saved}")
    try:
        restored = _read_pair(settings, settings.active, "previous TLS certificate")
        _write(settings.active / "instance.conf", _conf(settings), 0o644, replace=True)
        _fsync(settings.active)
        _start(settings)
        _probe(settings, settings.host, restored.leaf_der, restored.trust)
    except TlsError as exc:
        try:
            _rename(settings.active, settings.previous)
            if not moved:
                _fail("no former active pair exists to restore")
            _rename(saved / "active", settings.active)
            original = _read_pair(settings, settings.active, "active TLS certificate")
            _write(settings.active / "instance.conf", _conf(settings), 0o644, replace=True)
            _fsync(settings.active)
            _start(settings)
            _probe(settings, settings.host, original.leaf_der, original.trust)
        except TlsError as recovery:
            stopped = _stop_best_effort(settings)
            _fail(f"the previous pair could not be activated ({exc}); recovery failed "
                  f"({recovery}); {_stop_note(stopped)}; recoverable files remain "
                  f"in {settings.root}")
        _rmtree(saved)
        _fail(f"the previous pair could not be activated ({exc}); the original certificate "
              f"was restored and verified")
    _rmtree(saved)
    return pair.fingerprint


# --- commands -------------------------------------------------------------
def require_root():
    if os.geteuid() != 0:
        _fail("this command changes the TLS store and must run as root")
def _print_settings(s):
    if s.directory is None:
        print(f"URL {s.url}; host {s.host}:{s.url_port or 443}; "
              f"HTTPS {s.https_port}->443; upload {s.upload} MiB (nginx {s.body_mib}m); "
              f"project {s.project}; source {s.source}; USB {s.usb}")
        print("Deployment directory not inspected (no --dir supplied)")
        return
    print(f"Deployment {s.directory}; URL {s.url}; host {s.host}:{s.url_port or 443}")
    print(f"HTTPS {s.https_port}->443; upload {s.upload} MiB (nginx {s.body_mib}m); "
          f"project {s.project}; source {s.source}; USB {s.usb}")
    print(f"TLS store {s.root}")
def cmd_validate(settings, args):
    _print_settings(settings)
    cert, key, ca = (getattr(args, name, None) for name in ("cert", "key", "ca"))
    if not cert and not key:
        if ca:
            _fail("--ca requires --cert and --key")
        print("TLS settings valid.")
        return 0
    if not cert or not key:
        _fail("--cert and --key must be supplied together")
    pair = _pair(_read(cert, "TLS certificate"), _read(key, "TLS private key"),
                 settings, _read(ca, "TLS CA") if ca else None, "TLS candidate")
    print(f"TLS candidate: {pair.fingerprint}")
    print(f"  Subject: {pair.info['subject']}; Issuer: {pair.info['issuer']}")
    print(f"  Not after: {pair.info['not_after'].isoformat()}; SAN: {pair.info['san'] or '(none)'}")
    print(f"  Trust: {pair.trust}")
    print("TLS candidate valid.")
    return 0
def _only_lock(settings):
    return not [entry.name for entry in _entries(settings.root) if entry.name != ".lock"]
def _generated(settings):
    stage = _new_stage(settings)
    try:
        san = ("IP:" if settings.is_ip else "DNS:") + settings.host
        result = _ssl(["req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes",
                       "-days", "365", "-keyout", str(stage / "key.pem"),
                       "-out", str(stage / "fullchain.pem"), "-subj", f"/CN={settings.host}",
                       "-addext", f"subjectAltName={san}",
                       "-addext", "basicConstraints=critical,CA:FALSE",
                       "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
                       "-addext", "extendedKeyUsage=serverAuth"], check=False)
        if result.returncode != 0:
            _fail(f"self-signed certificate generation failed (exit {result.returncode})")
        os.chmod(stage / "key.pem", 0o600)
        os.chmod(stage / "fullchain.pem", 0o644)
        _write(stage / "instance.conf", _conf(settings), 0o644)
        pair = _pair(_read(stage / "fullchain.pem", "generated certificate"),
                     _read(stage / "key.pem", "generated private key", secret=True),
                     settings, None, "generated certificate")
        return stage, pair
    except TlsError:
        _rmtree(stage)
        raise
def cmd_init(settings, args):
    require_root()
    cert, key, ca = (getattr(args, name, None) for name in ("cert", "key", "ca"))
    if bool(cert) != bool(key):
        _fail("init requires both --cert and --key, or neither to generate")
    if ca and not cert:
        _fail("--ca requires --cert and --key")
    if settings.root.exists() and not _only_lock(settings):
        _fail("the TLS store is already initialized; refusing to replace it")
    with _locked(settings, create=True):
        if not _only_lock(settings):
            _fail("the TLS store is already initialized; refusing to replace it")
        if cert:
            stage, pair = _stage_pair(settings, _read(cert, "TLS certificate"),
                                      _read(key, "TLS private key"),
                                      _read(ca, "TLS CA") if ca else None, "TLS certificate")
        else:
            stage, pair = _generated(settings)
        _rename(stage, settings.active)
        _fsync(settings.root)
    print(f"Initialized TLS store: {settings.active}")
    print(f"Active certificate SHA-256: {pair.fingerprint}")
    if pair.trust == "self-signed":
        print("The active certificate is self-signed. Clients do not trust it by "
              "default; replace it with a CA-issued certificate.")
    return 0
def cmd_prepare(settings, args):
    if getattr(args, "check", False):
        pair = _active(settings)
        print(f"TLS store is valid for {settings.host}. SHA-256: {pair.fingerprint}")
        return 0
    require_root()
    with _locked(settings, create=False):
        _clean_stages(settings)
        _active(settings)
        _write(settings.active / "instance.conf", _conf(settings), 0o644, replace=True)
        _fsync(settings.active)
    print(f"TLS configuration prepared: server_name {settings.server_name}; "
          f"client_max_body_size {settings.body_mib}m.")
    return 0
def cmd_status(settings, args):
    print("SealForge TLS store (saved files only; the live proxy is not probed)")
    _print_settings(settings)
    if not settings.root.exists() and not settings.root.is_symlink():
        print("State: not initialized")
        return 0
    state = "not initialized"
    try:
        _check_store(settings)
    except TlsError as exc:
        print(f"State: damaged ({exc})")
        _print_recoverable(settings)
        return 0
    if settings.active.exists() or settings.active.is_symlink():
        try:
            _dir(settings.active, "tls/active")
            data = _read(settings.active / "fullchain.pem", "active TLS certificate")
            info = _info(_certs(data, "active TLS certificate")[0])
            expired = info["not_after"] <= datetime.datetime.now(datetime.timezone.utc)
            print(f"Saved certificate: {info['subject']}; issuer {info['issuer']}")
            print(f"Expires: {info['not_after'].isoformat()}{' (expired)' if expired else ''}")
            print(f"SAN: {info['san'] or '(none)'}; SHA-256 {info['fingerprint']}; "
                  f"trust {'self-signed' if info['self_signed'] else 'CA-issued'}")
            key = settings.active / "key.pem"
            if key.exists():
                _read(key, "active TLS private key", secret=True)
                print("Private key: present")
            else:
                print("Private key: missing")
            state = "initialized"
        except TlsError as exc:
            state = f"damaged ({exc})"
    else:
        print("Active pair: absent")
    for name, label in (("pending", "Pending CSR"), ("previous", "Previous")):
        print(f"{label}: {'present' if (settings.root / name).exists() else 'absent'}")
    if state != "initialized":
        _print_recoverable(settings)
    print(f"State: {state}")
    return 0


def _print_recoverable(settings):
    if not settings.previous.exists():
        return
    try:
        _previous(settings)
    except TlsError:
        return
    print("Recoverable: the active certificate is missing or damaged; "
          "run rollback to restore the previous pair.")

def cmd_csr(settings, args):
    require_root()
    with _locked(settings, create=False):
        _check_store(settings)
        stage = _stage_csr(settings)
        if settings.pending.exists():
            _rmtree(settings.pending)
        _rename(stage, settings.pending)
        _fsync(settings.root)
        csr = _read(settings.pending / "request.csr", "pending CSR")
    sys.stdout.write(csr.decode())
    return 0
def cmd_import(settings, args):
    require_root()
    if not getattr(args, "cert", None) or not getattr(args, "key", None):
        _fail("import requires --cert and --key")
    with _locked(settings, create=False):
        _clean_stages(settings)
        _check_store(settings)
        stage, pair = _stage_pair(settings, _read(args.cert, "TLS certificate"),
                                  _read(args.key, "TLS private key"),
                                  _read(args.ca, "TLS CA") if getattr(args, "ca", None) else None,
                                  "TLS certificate")
        fingerprint = _publish(settings, stage, pair)
    print(f"Active TLS certificate replaced: {fingerprint}")
    return 0
def cmd_install_response(settings, args):
    require_root()
    if getattr(args, "key", None):
        _fail("install-response uses the pending private key; do not pass --key")
    if not getattr(args, "cert", None):
        _fail("install-response requires --cert")
    with _locked(settings, create=False):
        _clean_stages(settings)
        _check_store(settings)
        _dir(settings.pending, "tls/pending")
        entries = _entries(settings.pending)
        if any(entry.name not in PENDING_FILES for entry in entries):
            _fail("unexpected entry in tls/pending")
        if not PENDING_FILES <= {entry.name for entry in entries}:
            _fail("no pending CSR exists; run the csr command first")
        key = _read(settings.pending / "key.pem", "pending private key", secret=True)
        _check_csr(_read(settings.pending / "request.csr", "pending CSR"), key,
                   settings, "pending CSR")
        stage, pair = _stage_pair(settings, _read(args.cert, "signed TLS certificate"), key,
                                  _read(args.ca, "TLS CA") if getattr(args, "ca", None) else None,
                                  "signed TLS certificate")
        fingerprint = _publish(settings, stage, pair, pending=True)
    print(f"Signed TLS certificate installed: {fingerprint}")
    return 0
def cmd_rollback(settings, args):
    require_root()
    with _locked(settings, create=False):
        _clean_stages(settings)
        _check_store(settings)
        if not settings.previous.exists():
            _fail("no previous TLS certificate to restore")
        fingerprint = _rollback(settings)
    print(f"Previous TLS certificate restored: {fingerprint}")
    return 0
def cmd_probe(settings, args):
    if not settings.root.exists() or settings.root.is_symlink():
        _fail(f"TLS store is not initialized: {settings.root}")
    pair = _active(settings)
    status = _probe(settings, settings.host, pair.leaf_der, pair.trust,
                    health=bool(getattr(args, "health", False)))
    message = f"TLS verified for {settings.host} on 127.0.0.1:{settings.https_port} (leaf SHA-256 {pair.fingerprint})"
    if status is not None:
        message += f"; application health: {status}"
    print(message)
    return 0


# --- CLI ------------------------------------------------------------------
def _add_pair(parser, allow_key=True):
    parser.add_argument("--cert", metavar="ABS")
    if allow_key:
        parser.add_argument("--key", metavar="ABS")
    parser.add_argument("--ca", metavar="ABS")
def _parser():
    parser = argparse.ArgumentParser(prog="sealforge-tls.py",
                                     description="Manage the SealForge TLS store.")
    parser.add_argument("--dir", metavar="ABS")
    parser.add_argument("--public-url", metavar="HTTPS_ORIGIN")
    parser.add_argument("--https-port", metavar="PORT")
    parser.add_argument("--upload-mib", metavar="MIB")
    parser.add_argument("--project-name", metavar="NAME")
    parser.add_argument("--source", choices=("local", "hub"))
    parser.add_argument("--usb", action="store_true")
    commands = parser.add_subparsers(dest="command", required=True)
    _add_pair(commands.add_parser("validate"))
    _add_pair(commands.add_parser("init"))
    commands.add_parser("prepare").add_argument("--check", action="store_true")
    commands.add_parser("status")
    commands.add_parser("csr")
    _add_pair(commands.add_parser("import"))
    _add_pair(commands.add_parser("install-response"), allow_key=False)
    commands.add_parser("rollback")
    commands.add_parser("probe").add_argument("--health", action="store_true")
    return parser
def main(argv=None):
    args = _parser().parse_args(argv)
    handlers = {"validate": cmd_validate, "init": cmd_init, "prepare": cmd_prepare,
                "status": cmd_status, "csr": cmd_csr, "import": cmd_import,
                "install-response": cmd_install_response, "rollback": cmd_rollback,
                "probe": cmd_probe}
    try:
        return handlers[args.command](_settings(args), args)
    except TlsError as exc:
        print(f"sealforge-tls: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("sealforge-tls: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
