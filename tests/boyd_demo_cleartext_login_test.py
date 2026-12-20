#!/usr/bin/env python3
"""Security tests for the boyd CLI public demo Argo login and demo app.

The property under test: an on-path observer of the URL `boyd` tells the
browser to open must not be able to read the demo Argo admin secret the CLI
hands the engineer, and neither that login nor the demo app may be opened
over cleartext HTTP.

These tests execute boyd-cli/0.1.0/scripts/boyd. kubectl, open, and pbcopy are
local stand-ins so the run does not contact a cluster; URL construction, the
admin-secret decode, and the clipboard handoff are the real script.
"""

from __future__ import annotations

import base64
import http.client
import os
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BOYD = REPO / "boyd-cli" / "0.1.0" / "scripts" / "boyd"

# Obvious placeholder. Not a credential.
ADMIN_SECRET = b"placeholder-admin-secret-do-not-use-0123456789abcdef"
ARGO_LB_HOST = "demo-argo-lb.example.test"
APP_LB_HOST = "demo-app-lb.example.test"

URL_RE = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)


class ObserverResult:
    def __init__(self, raw: bytes, body: bytes):
        self.raw = raw
        self.body = body


def _listen() -> socket.socket:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(5)
    return srv


def _pump(src: socket.socket, dst: socket.socket, record: bytearray | None) -> None:
    src.settimeout(5)
    try:
        while True:
            try:
                data = src.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            if record is not None:
                record.extend(data)
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _read_http_message(conn: socket.socket) -> tuple[bytes, bytes]:
    conn.settimeout(5)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    header, _, rest = data.partition(b"\r\n\r\n")
    match = re.search(br"(?i)content-length:\s*(\d+)", header)
    need = int(match.group(1)) if match else 0
    while len(rest) < need:
        chunk = conn.recv(4096)
        if not chunk:
            break
        rest += chunk
    return header + b"\r\n\r\n" + rest[:need], rest[:need]


def _http_ok() -> bytes:
    return b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def _make_cert(directory: Path) -> tuple[str, str]:
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )
    return str(cert), str(key)


def transmit(scheme: str, body: bytes, workdir: Path) -> ObserverResult:
    """Submit `body` with the given URL scheme and record bytes on the TCP path.

    A dumb TCP proxy stands in for an on-path observer. HTTP uses
    http.client.HTTPConnection, which writes the request and body onto a plain
    socket (http/client.py HTTPConnection.connect and send). HTTPS uses
    HTTPSConnection.connect, which wraps that socket with TLS before send.
    The proxy records the client-to-server TCP bytes. The backend records the
    body it actually parsed, so a capture that never sent `body` cannot pass.
    """
    scheme = scheme.lower()
    if scheme not in ("http", "https"):
        raise AssertionError(f"unsupported scheme {scheme!r}")

    tls_ctx = None
    if scheme == "https":
        cert, key = _make_cert(workdir)
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(cert, key)
        tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    backend_srv = _listen()
    proxy_srv = _listen()
    raw = bytearray()
    parsed: dict[str, bytes] = {}
    errors: list[BaseException] = []

    def backend() -> None:
        try:
            conn, _ = backend_srv.accept()
            try:
                if tls_ctx is not None:
                    conn = tls_ctx.wrap_socket(conn, server_side=True)
                _message, got = _read_http_message(conn)
                parsed["body"] = got
                conn.sendall(_http_ok())
            finally:
                conn.close()
        except BaseException as exc:  # noqa: BLE001 - surfaced to the assertion
            errors.append(exc)

    def proxy() -> None:
        try:
            client, _ = proxy_srv.accept()
            upstream = socket.create_connection(backend_srv.getsockname(), timeout=5)
            try:
                to_server = threading.Thread(
                    target=_pump, args=(client, upstream, raw), daemon=True
                )
                to_client = threading.Thread(
                    target=_pump, args=(upstream, client, None), daemon=True
                )
                to_server.start()
                to_client.start()
                to_server.join(timeout=5)
                to_client.join(timeout=5)
            finally:
                client.close()
                upstream.close()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=backend, daemon=True),
        threading.Thread(target=proxy, daemon=True),
    ]
    for thread in threads:
        thread.start()

    try:
        if scheme == "http":
            client = http.client.HTTPConnection(
                "127.0.0.1", proxy_srv.getsockname()[1], timeout=5
            )
        else:
            client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            client_ctx.check_hostname = False
            client_ctx.verify_mode = ssl.CERT_NONE
            client = http.client.HTTPSConnection(
                "127.0.0.1",
                proxy_srv.getsockname()[1],
                timeout=5,
                context=client_ctx,
            )
        client.request(
            "POST",
            "/login",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        response = client.getresponse()
        response.read()
        client.close()
    finally:
        for thread in threads:
            thread.join(timeout=5)
        backend_srv.close()
        proxy_srv.close()

    if errors:
        raise AssertionError(f"observer harness failed: {errors!r}")
    if "body" not in parsed:
        raise AssertionError("backend did not receive a request")
    return ObserverResult(bytes(raw), parsed["body"])


class BoydHarness:
    def __init__(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.stub_dir = root / "bin"
        self.stub_dir.mkdir()
        self.kubectl_log = root / "kubectl.log"
        self.open_log = root / "open.log"
        self.clipboard = root / "clipboard"
        self.cert_dir = root / "certs"
        self.cert_dir.mkdir()
        self._write_stubs()

    def close(self) -> None:
        self.directory.cleanup()

    def _write_stubs(self) -> None:
        (self.stub_dir / "kubectl").write_text(
            """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "${KUBECTL_LOG:?}"
joined=" $* "
if [[ $joined == *" /readyz"* ]]; then
  exit 0
fi
if [[ $joined == *" get secret "* ]]; then
  printf '%s' "${ADMIN_SECRET_B64:?}"
  exit 0
fi
if [[ $joined == *" get svc "* ]]; then
  prev=
  svc=
  for arg in "$@"; do
    if [[ $prev == svc ]]; then
      svc=$arg
    fi
    prev=$arg
  done
  case "$svc" in
    argocd-server) printf '%s' "${ARGO_LB_HOST:?}" ;;
    boyd) printf '%s' "${APP_LB_HOST:?}" ;;
    *) echo "unexpected service: $svc" >&2; exit 1 ;;
  esac
  exit 0
fi
echo "unexpected kubectl: $*" >&2
exit 1
""",
            encoding="utf-8",
        )
        (self.stub_dir / "open").write_text(
            """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "${OPEN_LOG:?}"
""",
            encoding="utf-8",
        )
        (self.stub_dir / "pbcopy").write_text(
            """#!/usr/bin/env bash
cat > "${CLIPBOARD_FILE:?}"
""",
            encoding="utf-8",
        )
        for name in ("kubectl", "open", "pbcopy"):
            os.chmod(self.stub_dir / name, 0o755)

    def env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["PATH"] = str(self.stub_dir) + os.pathsep + "/usr/bin" + os.pathsep + "/bin"
        env["KUBECTL_LOG"] = str(self.kubectl_log)
        env["OPEN_LOG"] = str(self.open_log)
        env["CLIPBOARD_FILE"] = str(self.clipboard)
        env["ADMIN_SECRET_B64"] = base64.b64encode(ADMIN_SECRET).decode("ascii")
        env["ARGO_LB_HOST"] = ARGO_LB_HOST
        env["APP_LB_HOST"] = APP_LB_HOST
        return env

    def reset_logs(self) -> None:
        for path in (self.kubectl_log, self.open_log, self.clipboard):
            path.write_bytes(b"")

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        self.reset_logs()
        return subprocess.run(
            [str(BOYD), *args],
            env=self.env(),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )


def urls_in(*chunks: str) -> list[str]:
    found: list[str] = []
    for chunk in chunks:
        for match in URL_RE.findall(chunk):
            url = match.rstrip(").,;")
            if url not in found:
                found.append(url)
    return found


def check_observer_harness(workdir: Path) -> None:
    sample = b"placeholder-observer-harness-sample-0123456789abcdef"
    http = transmit("http", sample, workdir)
    if http.body != sample or sample not in http.raw:
        raise AssertionError("observer harness did not record a cleartext HTTP body")
    https = transmit("https", sample, workdir)
    if https.body != sample:
        raise AssertionError("observer harness TLS backend did not receive the body")
    if sample in https.raw:
        raise AssertionError("observer harness saw the body in cleartext on a TLS connection")


class DemoCleartextLoginTests(unittest.TestCase):
    def setUp(self) -> None:
        self.boyd = BoydHarness()

    def tearDown(self) -> None:
        self.boyd.close()

    def test_demo_argo_admin_login_is_not_readable_in_cleartext(self) -> None:
        """boyd argo demo must not send the handed-off admin secret in cleartext.

        Covers boyd-cli/0.1.0/scripts/boyd cmd_argo (the public demo branch) and
        the password handoff that command tells the engineer to use. Demo is the
        environment cmd_vpn treats as reachable with no VPN.
        """
        check_observer_harness(self.boyd.cert_dir)

        vpn = self.boyd.run("vpn", "demo")
        vpn_open = self.boyd.open_log.read_text(encoding="utf-8")
        vpn_kubectl = self.boyd.kubectl_log.read_text(encoding="utf-8")

        password = self.boyd.run("argo", "demo", "password")
        clipboard = self.boyd.clipboard.read_bytes()
        password_kubectl = self.boyd.kubectl_log.read_text(encoding="utf-8")
        password_open = self.boyd.open_log.read_text(encoding="utf-8")
        handed: bytes | None
        if password.returncode == 0 and clipboard:
            if clipboard != ADMIN_SECRET:
                self.fail(
                    "boyd argo demo password wrote a clipboard value that is not "
                    "the decoded cluster admin secret"
                )
            if "argocd-initial-admin-secret" not in password_kubectl:
                self.fail(
                    "password command did not read argocd-initial-admin-secret:\n"
                    + password_kubectl
                )
            handed = clipboard
        else:
            handed = None

        login = self.boyd.run("argo", "demo")
        opened = self.boyd.open_log.read_text(encoding="utf-8")
        kubectl_log = self.boyd.kubectl_log.read_text(encoding="utf-8")
        presented = urls_in(login.stdout, login.stderr, opened)

        if login.returncode != 0:
            self.fail(
                "boyd argo demo did not complete the public login path\n"
                f"stdout:\n{login.stdout}\nstderr:\n{login.stderr}\n"
                f"kubectl:\n{kubectl_log}"
            )
        if not presented:
            self.fail(
                "boyd argo demo presented no login URL\n"
                f"stdout:\n{login.stdout}\nopen:\n{opened}"
            )

        problems: list[str] = []
        for url in presented:
            parsed = urllib.parse.urlparse(url)
            scheme = (parsed.scheme or "").lower()
            if scheme != "https":
                detail = f"{url} uses {scheme or 'no'} scheme"
                if parsed.hostname == ARGO_LB_HOST:
                    detail += " and its host is the demo Argo load balancer hostname"
                problems.append(detail)
                continue
            if handed is None:
                continue
            observed = transmit(scheme, handed, self.boyd.cert_dir)
            if observed.body != handed:
                problems.append(f"{url}: login submission did not carry the admin secret")
            if handed in observed.raw:
                problems.append(
                    f"{url}: an on-path observer read the admin secret on the connection"
                )

        if handed is not None and handed in (login.stdout + login.stderr).encode():
            problems.append("boyd argo demo printed the admin secret")

        if problems or any(urllib.parse.urlparse(url).scheme.lower() != "https" for url in presented):
            cleartext = [
                url
                for url in presented
                if urllib.parse.urlparse(url).scheme.lower() != "https"
            ]
            if cleartext and handed is not None:
                observed = transmit(
                    urllib.parse.urlparse(cleartext[0]).scheme,
                    handed,
                    self.boyd.cert_dir,
                )
                if observed.body == handed and handed in observed.raw:
                    problems.append(
                        "cleartext capture of the opened login contained the "
                        "admin secret the password command put on the clipboard"
                    )
            self.fail(
                "demo Argo login is exposed to an on-path observer\n"
                + "\n".join(problems)
                + "\n"
                + f"vpn demo stdout: {vpn.stdout!r} (exit {vpn.returncode})\n"
                + f"vpn demo open log: {vpn_open!r}\n"
                + f"vpn demo kubectl log: {vpn_kubectl!r}\n"
                + f"password stdout: {password.stdout!r} exit {password.returncode}\n"
                + f"password open log: {password_open!r}\n"
                + f"password kubectl: {password_kubectl!r}\n"
                + f"login stdout: {login.stdout!r}\n"
                + f"open log: {opened!r}\n"
                + f"kubectl: {kubectl_log!r}"
            )

    def test_demo_app_is_not_opened_over_cleartext_http(self) -> None:
        """boyd open demo must open the public demo app over HTTPS.

        Covers boyd-cli/0.1.0/scripts/boyd cmd_open for demo.
        """
        opened_cmd = self.boyd.run("open", "demo")
        opened = self.boyd.open_log.read_text(encoding="utf-8")
        kubectl_log = self.boyd.kubectl_log.read_text(encoding="utf-8")
        presented = urls_in(opened_cmd.stdout, opened_cmd.stderr, opened)

        if opened_cmd.returncode != 0:
            self.fail(
                "boyd open demo did not complete\n"
                f"stdout:\n{opened_cmd.stdout}\nstderr:\n{opened_cmd.stderr}\n"
                f"kubectl:\n{kubectl_log}"
            )
        if not presented:
            self.fail(
                "boyd open demo presented no URL\n"
                f"stdout:\n{opened_cmd.stdout}\nopen:\n{opened}"
            )

        problems: list[str] = []
        for url in presented:
            parsed = urllib.parse.urlparse(url)
            scheme = (parsed.scheme or "").lower()
            if scheme != "https":
                detail = f"{url} uses {scheme or 'no'} scheme"
                if parsed.hostname == APP_LB_HOST:
                    detail += " and its host is the demo app load balancer hostname"
                problems.append(detail)

        if problems:
            self.fail(
                "demo app is opened over cleartext HTTP\n"
                + "\n".join(problems)
                + "\n"
                + f"stdout: {opened_cmd.stdout!r}\n"
                + f"open log: {opened!r}\n"
                + f"kubectl: {kubectl_log!r}"
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
