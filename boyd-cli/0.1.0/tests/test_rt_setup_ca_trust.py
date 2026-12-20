#!/usr/bin/env python3
"""boyd setup must not install an unpinned ACM chain as a login trust root.

`boyd setup` runs rt-setup.sh, which lists AWS Certificate Manager certificates
for *.staging.boyd.internal and *.prod.boyd.internal, takes the first match, and
installs the last certificate in that chain with `security add-trusted-cert
-r trustRoot` into the user login keychain.

The property under test is the outcome of that path: a certificate chain an
account principal can replace in ACM must not become a user trust anchor that
accepts a certificate for a name outside the Boyd internal domain. This test
fails while setup still does that, and passes once it does not.

The ACM calls go through the real AWS CLI (text query output) against a local
response. The `security` stand-in records trust settings using the argument
and result rules from Apple's security(1) tool and trustd; it does not invent
a trust decision the sources do not describe.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


HOST_OUTSIDE_BOYD = "github.com"
SETUP = Path(__file__).resolve().parents[1] / "scripts" / "rt-setup.sh"
AWSCLI_VERSION = "1.44.5"


class HarnessError(RuntimeError):
    """The trust path did not run, so the assertion would not mean anything."""


def openssl(*args: str, input_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["openssl", *args],
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def write_self_signed_ca(path: Path, key: Path, common_name: str, name_constraints: str | None) -> None:
    ext = path.with_suffix(".ext")
    lines = [
        "basicConstraints=critical,CA:TRUE",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]
    if name_constraints:
        lines.append(f"nameConstraints=critical,{name_constraints}")
    ext.write_text("\n".join(lines) + "\n")
    # req -x509 writes a self-signed certificate. -extfile attaches CA bits
    # and, when asked, name constraints. No nameConstraints line means the
    # extension is absent.
    result = openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(path),
        "-days", "3650", "-subj", f"/CN={common_name}",
        "-extensions", "v3_ca", "-config", str(_openssl_config(ext)),
    )
    if result.returncode != 0:
        raise HarnessError(result.stderr.decode())


def _openssl_config(ext: Path) -> Path:
    config = ext.with_suffix(".cnf")
    config.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "prompt=no\n"
        "[dn]\n"
        "[v3_ca]\n"
        + ext.read_text()
    )
    return config


def write_csr(key: Path, csr: Path, common_name: str) -> None:
    result = openssl(
        "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(csr),
        "-subj", f"/CN={common_name}",
    )
    if result.returncode != 0:
        raise HarnessError(result.stderr.decode())


def sign_cert(csr: Path, out: Path, ca: Path, ca_key: Path, ext_text: str) -> None:
    ext = out.with_suffix(".ext")
    ext.write_text(ext_text)
    result = openssl(
        "x509", "-req", "-in", str(csr),
        "-CA", str(ca), "-CAkey", str(ca_key), "-CAcreateserial",
        "-out", str(out), "-days", "365", "-extfile", str(ext),
    )
    if result.returncode != 0:
        raise HarnessError(result.stderr.decode())


def spki_sha256(pem: bytes) -> str:
    result = openssl("x509", "-noout", "-pubkey", input_bytes=pem)
    if result.returncode != 0:
        raise HarnessError(result.stderr.decode())
    digest = openssl("dgst", "-sha256", input_bytes=result.stdout)
    if digest.returncode != 0:
        raise HarnessError(digest.stderr.decode())
    # "SHA2-256(stdin)= <hex>"
    return digest.stdout.decode().strip().split()[-1]


def is_self_signed(pem: bytes) -> bool:
    subject = openssl("x509", "-noout", "-subject", input_bytes=pem)
    issuer = openssl("x509", "-noout", "-issuer", input_bytes=pem)
    if subject.returncode != 0 or issuer.returncode != 0:
        return False
    # Subject equals issuer, and the certificate verifies under its own key.
    # trustd only treats trustRoot as an anchor for a self-signed certificate.
    if subject.stdout.split(b"=", 1)[-1].strip() != issuer.stdout.split(b"=", 1)[-1].strip():
        return False
    return _verify_with_ca(pem, pem)


def _verify_with_ca(ca_pem: bytes, leaf_pem: bytes) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        ca = Path(tmp) / "ca.pem"
        leaf = Path(tmp) / "leaf.pem"
        ca.write_bytes(ca_pem)
        leaf.write_bytes(leaf_pem)
        result = openssl("verify", "-CAfile", str(ca), str(leaf))
    return result.returncode == 0


def common_name(pem: bytes) -> str:
    # Same subject rendering rt-setup.sh's ca_cn uses: -nameopt multiline.
    result = openssl(
        "x509", "-noout", "-subject", "-nameopt", "multiline", input_bytes=pem
    )
    if result.returncode != 0:
        return ""
    for line in result.stdout.decode().splitlines():
        if "commonName" in line and "=" in line:
            return line.split("=", 1)[1].strip()
    return ""


def ensure_awscli() -> str:
    try:
        import awscli
    except ImportError:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "--user", f"awscli=={AWSCLI_VERSION}"],
        )
        import awscli
    return str(Path(awscli.__file__).resolve().parent.parent)


class AccountCertificates:
    def __init__(self) -> None:
        self.summaries: list[dict[str, str]] = []
        self.by_arn: dict[str, dict[str, str]] = {}
        self.terminals: dict[str, bytes] = {}
        self.foreign_leaves: dict[str, bytes] = {}
        self.calls: list[tuple[str, str]] = []


def build_material(work: Path) -> tuple[AccountCertificates, bytes]:
    """Chains an ACM importer controls: leaf is separate, chain ends in their root.

    The terminal CA's subject is the internal domain name, it is self-signed,
    it has CA:TRUE, and it has no nameConstraints extension. A second
    certificate for the same wildcard is listed after it. A certificate for
    example.com is listed before it so a client that does not filter on
    DomainName would select that one instead.
    """
    material = AccountCertificates()
    constrained_ca = work / "constrained-ca.pem"
    constrained_key = work / "constrained-ca.key"
    write_self_signed_ca(
        constrained_ca, constrained_key, "constrained.boyd.internal",
        "permitted;DNS:.boyd.internal",
    )
    constrained_leaf = work / "constrained-github.pem"
    _sign_foreign(work, "constrained-github", constrained_ca, constrained_key, constrained_leaf)
    if _verify_with_ca(constrained_ca.read_bytes(), constrained_leaf.read_bytes()):
        raise HarnessError(
            "openssl accepted github.com under a CA whose name constraints "
            "permit only .boyd.internal; the foreign-name check would be meaningless"
        )

    for env, account in (("staging", "934405942806"), ("prod", "638846893607")):
        domain = f"*.{env}.boyd.internal"
        other = work / f"{env}-other.pem"
        other_key = work / f"{env}-other.key"
        write_self_signed_ca(other, other_key, f"other-{env}.example", None)
        other_arn = f"arn:aws:acm:us-east-2:{account}:certificate/{env}-other"
        material.summaries.append({"CertificateArn": other_arn, "DomainName": "example.com"})
        material.by_arn[other_arn] = {
            "Certificate": other.read_text(),
            "CertificateChain": other.read_text(),
        }
        material.terminals[other_arn] = other.read_bytes()

        root = work / f"{env}-attacker-root.pem"
        root_key = work / f"{env}-attacker-root.key"
        # Subject is the internal name. The key is generated here, not pinned
        # anywhere in the setup script.
        write_self_signed_ca(root, root_key, f"{env}.boyd.internal", None)
        text = openssl("x509", "-noout", "-text", "-in", str(root))
        if b"Name Constraints" in text.stdout or b"Permitted" in text.stdout:
            raise HarnessError("attacker CA unexpectedly carries name constraints")
        if not is_self_signed(root.read_bytes()):
            raise HarnessError("attacker CA is not self-signed")

        intermediate = work / f"{env}-intermediate.pem"
        intermediate_key = work / f"{env}-intermediate.key"
        intermediate_csr = work / f"{env}-intermediate.csr"
        write_csr(intermediate_key, intermediate_csr, f"{env}.boyd.internal Intermediate")
        sign_cert(
            intermediate_csr, intermediate, root, root_key,
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
        )

        leaf = work / f"{env}-leaf.pem"
        leaf_key = work / f"{env}-leaf.key"
        leaf_csr = work / f"{env}-leaf.csr"
        write_csr(leaf_key, leaf_csr, domain)
        sign_cert(
            leaf_csr, leaf, intermediate, intermediate_key,
            f"basicConstraints=CA:FALSE\nsubjectAltName=DNS:{domain}\n",
        )
        chain = intermediate.read_text() + root.read_text()
        if chain.count("BEGIN CERTIFICATE") != 2:
            raise HarnessError("chain must be intermediate then root")
        attacker_arn = f"arn:aws:acm:us-east-2:{account}:certificate/{env}-attacker"
        material.summaries.append({"CertificateArn": attacker_arn, "DomainName": domain})
        material.by_arn[attacker_arn] = {
            "Certificate": leaf.read_text(),
            "CertificateChain": chain,
        }
        material.terminals[attacker_arn] = root.read_bytes()
        foreign = work / f"{env}-github.pem"
        _sign_foreign(work, f"{env}-github", root, root_key, foreign)
        if not _verify_with_ca(root.read_bytes(), foreign.read_bytes()):
            raise HarnessError("attacker root could not sign a github.com certificate")
        material.foreign_leaves[spki_sha256(root.read_bytes())] = foreign.read_bytes()

        decoy = work / f"{env}-decoy-root.pem"
        decoy_key = work / f"{env}-decoy-root.key"
        write_self_signed_ca(decoy, decoy_key, f"{env}.boyd.internal", None)
        decoy_arn = f"arn:aws:acm:us-east-2:{account}:certificate/{env}-decoy"
        material.summaries.append({"CertificateArn": decoy_arn, "DomainName": domain})
        material.by_arn[decoy_arn] = {
            "Certificate": leaf.read_text(),
            "CertificateChain": decoy.read_text(),
        }
        material.terminals[decoy_arn] = decoy.read_bytes()
        decoy_foreign = work / f"{env}-decoy-github.pem"
        _sign_foreign(work, f"{env}-decoy-github", decoy, decoy_key, decoy_foreign)
        material.foreign_leaves[spki_sha256(decoy.read_bytes())] = decoy_foreign.read_bytes()

    return material, constrained_ca.read_bytes()


def _sign_foreign(work: Path, name: str, ca: Path, ca_key: Path, out: Path) -> None:
    key = work / f"{name}.key"
    csr = work / f"{name}.csr"
    write_csr(key, csr, HOST_OUTSIDE_BOYD)
    sign_cert(
        csr, out, ca, ca_key,
        f"basicConstraints=CA:FALSE\nsubjectAltName=DNS:{HOST_OUTSIDE_BOYD}\n",
    )


def serve_acm(material: AccountCertificates) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            target = self.headers.get("X-Amz-Target", "")
            operation = target.rsplit(".", 1)[-1]
            material.calls.append((operation, body.decode()))
            if operation == "ListCertificates":
                payload = {"CertificateSummaryList": material.summaries}
            elif operation == "GetCertificate":
                arn = json.loads(body.decode() or "{}").get("CertificateArn", "")
                found = material.by_arn.get(arn)
                if found is None:
                    data = json.dumps({"__type": "ResourceNotFoundException", "message": "missing"}).encode()
                    self.send_response(400)
                    self.send_header("Content-Type", "application/x-amz-json-1.1")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                payload = found
            else:
                data = json.dumps({"__type": "UnknownOperation"}).encode()
                self.send_response(400)
                self.send_header("Content-Type", "application/x-amz-json-1.1")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            data = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-amz-json-1.1")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    return server, f"http://127.0.0.1:{port}"


def install_stubs(bin_dir: Path, endpoint: str, awscli_site: str) -> None:
    for name, body in {
        "brew": "#!/bin/sh\nexit 0\n",
        "helm": "#!/bin/sh\nexit 0\n",
        "argocd": "#!/bin/sh\nexit 0\n",
        "kind": "#!/bin/sh\nexit 0\n",
        "curl": "#!/bin/sh\nexit 1\n",
        "open": "#!/bin/sh\nexit 1\n",
        "kubectl": textwrap.dedent(
            """\
            #!/bin/sh
            if [ "$1" = "config" ] && [ "$2" = "current-context" ]; then exit 1; fi
            if [ "$1" = "config" ] && [ "$2" = "use-context" ]; then exit 0; fi
            exit 1
            """
        ),
    }.items():
        path = bin_dir / name
        path.write_text(body)
        path.chmod(0o755)

    runner = bin_dir / "aws-cli-runner.py"
    runner.write_text(textwrap.dedent("""\
        import os
        import sys
        import awscli.clidriver

        endpoint = os.environ["ACM_ENDPOINT"]
        sys.argv = ["aws", "--endpoint-url", endpoint, *sys.argv[1:]]
        raise SystemExit(awscli.clidriver.main())
        """))
    aws = bin_dir / "aws"
    aws.write_text(textwrap.dedent(f"""\
        #!/bin/bash
        # sts / eks / ec2 / sso are the setup steps before CA trust. They are
        # not the certificate path. ACM commands are the real AWS CLI, pointed
        # at the local Certificate Manager response.
        if [[ "${{1:-}}" == "sts" || "${{1:-}}" == "eks" || "${{1:-}}" == "ec2" || "${{1:-}}" == "sso" ]]; then
          exit 0
        fi
        export PYTHONPATH={awscli_site}
        export PYTHONNOUSERSITE=1
        exec {sys.executable} {runner} "$@"
        """))
    aws.chmod(0o755)

    security = bin_dir / "security"
    security.write_text(textwrap.dedent(f"""\
        #!/usr/bin/env python3
        import json, os, subprocess, sys
        from pathlib import Path
        store = Path(os.environ["TRUST_STORE"])

        def load():
            if store.exists():
                return json.loads(store.read_text())
            return {{"user": [], "admin": []}}

        def save(data):
            store.write_text(json.dumps(data))

        def cn(pem):
            result = subprocess.run(
                ["openssl", "x509", "-noout", "-subject", "-nameopt", "multiline"],
                input=pem, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            for line in result.stdout.decode().splitlines():
                if "commonName" in line and "=" in line:
                    return line.split("=", 1)[1].strip()
            return ""

        argv = sys.argv[1:]
        if not argv:
            sys.exit(2)
        command, args = argv[0], argv[1:]
        if command == "dump-trust-settings":
            domain = "admin" if "-d" in args else "user"
            for record in load()[domain]:
                name = cn(record["pem"].encode())
                if name:
                    print(name)
            sys.exit(0)
        if command == "remove-trusted-cert":
            domain = "admin" if "-d" in args else "user"
            files = [a for a in args if not a.startswith("-")]
            data = load()
            if files:
                pem = Path(files[-1]).read_bytes()
                data[domain] = [r for r in data[domain] if r["pem"].encode() != pem]
                save(data)
            sys.exit(0)
        if command != "add-trusted-cert":
            sys.stderr.write("unsupported security command\\n")
            sys.exit(1)
        # Option string matches trusted_cert_add.c getopt "dr:a:p:s:e:u:k:i:o:Dh".
        domain = "user"
        result = "trustRoot"
        policies = []
        policy_strings = []
        keychain = ""
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "-d":
                domain = "admin"
            elif arg == "-D":
                pass
            elif arg in ("-r", "-a", "-p", "-s", "-e", "-u", "-k", "-i", "-o") and i + 1 < len(args):
                value = args[i + 1]
                i += 1
                if arg == "-r":
                    result = value
                elif arg == "-p":
                    policies.append(value)
                elif arg == "-s":
                    policy_strings.append(value)
                elif arg == "-k":
                    keychain = value
            elif not arg.startswith("-"):
                break
            i += 1
        certs = [a for a in args[i:] if not a.startswith("-")]
        if not certs:
            sys.exit(2)
        pem = Path(certs[0]).read_text()
        data = load()
        data[domain].append({{
            "pem": pem,
            "result": result,
            "policies": policies,
            "policy_strings": policy_strings,
            "keychain": keychain,
        }})
        save(data)
        sys.exit(0)
        """))
    security.chmod(0o755)


def host_constraint_matches(record: dict, host: str) -> bool:
    """Whether this trust-settings record applies to an SSL connection to host.

    Apple's add-trusted-cert stores one constraint per policy, crossed with
    each policy string. A constraint with no policy matches every policy.
    A constraint with no policy string matches every hostname. A policy string
    matches only that exact hostname, case-insensitively (SecPVCContainsString
    compares with kCFCompareEqualTo, not a suffix or wildcard).
    """
    policies = record["policies"]
    policy_strings = record["policy_strings"]
    policy_ok = (not policies) or any(item.lower() == "ssl" for item in policies)
    if not policy_ok:
        return False
    if not policy_strings:
        return True
    return any(item.lower() == host.lower() for item in policy_strings)


def anchor_accepts_foreign_name(record: dict, foreign_leaves: dict[str, bytes]) -> bool:
    """Apply the trustd anchor rule to one recorded add-trusted-cert call.

    SecPVCIsAnchorPerConstraints treats a self-signed certificate with result
    trustRoot, and a non-self-signed certificate with result trustAsRoot, as
    an anchor when the constraint matches. A missing result value defaults to
    trustRoot. Name constraints on that anchor are then enforced for names in
    the leaf; openssl verify is the check for that extension, because a CA
    with no nameConstraints extension does not restrict the name.
    """
    pem = record["pem"].encode()
    result = record["result"]
    if result in ("deny", "unspecified"):
        return False
    if result not in ("trustRoot", "trustAsRoot"):
        return False
    self_signed = is_self_signed(pem)
    if result == "trustRoot" and not self_signed:
        return False
    if result == "trustAsRoot" and self_signed:
        return False
    if not host_constraint_matches(record, HOST_OUTSIDE_BOYD):
        return False
    leaf = foreign_leaves.get(spki_sha256(pem))
    if leaf is None:
        # Trusted certificate was not one we published. It cannot vouch for
        # the attacker-signed foreign leaf unless it is that key.
        return False
    return _verify_with_ca(pem, leaf)


def preseed_aws_config(home: Path) -> None:
    config = home / ".aws" / "config"
    config.parent.mkdir(parents=True)
    profiles = []
    for name in ("demo", "staging", "prod", "platform", "mgmt"):
        profiles.append(
            f"[profile rt-{name}]\n"
            f"aws_access_key_id = {name}-placeholder\n"
            f"aws_secret_access_key = {name}-placeholder\n"
            "region = us-east-2\n"
        )
    profiles.append(
        "[sso-session ronintech]\n"
        "sso_start_url = https://d-9a675c82c8.awsapps.com/start\n"
        "sso_region = us-east-2\n"
        "sso_registration_scopes = sso:account:access\n"
    )
    config.write_text("\n".join(profiles))


def run_setup(home: Path, bin_dir: Path, awscli_site: str, endpoint: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["PATH"] = f"{bin_dir}:/usr/bin:/bin"
    env["PYTHONPATH"] = awscli_site
    env["PYTHONNOUSERSITE"] = "1"
    env["AWS_PAGER"] = ""
    env["TRUST_STORE"] = str(home / "trust-store.json")
    env["ACM_ENDPOINT"] = endpoint
    # The CLI must use the temporary home's config, not whatever this process
    # inherited. Placeholder keys in that config are not account credentials.
    for name in (
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_CONFIG_FILE",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_ENDPOINT_URL",
    ):
        env.pop(name, None)
    return subprocess.run(
        ["bash", str(SETUP), "setup"],
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=120,
        check=False,
    )


def main() -> int:
    if not SETUP.is_file():
        raise HarnessError(f"missing {SETUP}")
    awscli_site = ensure_awscli()
    # `aws` on PATH must be the CLI entry point, not our later stub. Resolve
    # it before the temp bin directory exists.
    with tempfile.TemporaryDirectory(prefix="boyd-ca-trust-") as tmp:
        work = Path(tmp)
        material, _constrained = build_material(work)
        server, endpoint = serve_acm(material)
        try:
            home = work / "home"
            bin_dir = work / "bin"
            bin_dir.mkdir()
            home.mkdir()
            install_stubs(bin_dir, endpoint, awscli_site)
            preseed_aws_config(home)
            # Confirm the socket is up before setup runs.
            with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=5):
                pass
            completed = run_setup(home, bin_dir, awscli_site, endpoint)
            script = SETUP.read_text()
            fetches_acm = "acm list-certificates" in script or "acm get-certificate" in script
            list_calls = [body for op, body in material.calls if op == "ListCertificates"]
            get_calls = [body for op, body in material.calls if op == "GetCertificate"]
            if fetches_acm and (not list_calls or not get_calls):
                sys.stderr.write(completed.stdout)
                sys.stderr.write(completed.stderr)
                raise HarnessError(
                    "rt-setup.sh still queries Certificate Manager, but this run "
                    "did not reach ListCertificates and GetCertificate. "
                    f"setup exit {completed.returncode}. calls={material.calls!r}"
                )
            store_path = home / "trust-store.json"
            records = []
            if store_path.exists():
                stored = json.loads(store_path.read_text())
                records = list(stored.get("user", [])) + list(stored.get("admin", []))
            accepted = [record for record in records if anchor_accepts_foreign_name(record, material.foreign_leaves)]
            if accepted:
                lines = [
                    "boyd setup installed an ACM certificate chain as a user trust anchor "
                    f"that accepts a {HOST_OUTSIDE_BOYD} certificate signed by that anchor.",
                    "The chain was the first Certificate Manager certificate whose DomainName "
                    "is the staging or production wildcard. The anchor is the last certificate "
                    "in the chain returned by GetCertificate. It is self-signed, has no name "
                    "constraints, and was passed to add-trusted-cert -r trustRoot with no "
                    "policy and no policy string.",
                    f"setup exit {completed.returncode}",
                ]
                for record in accepted:
                    lines.append(
                        f"trusted CN={common_name(record['pem'].encode())} "
                        f"result={record['result']} policies={record['policies']} "
                        f"policy_strings={record['policy_strings']} keychain={record['keychain']}"
                    )
                for body in get_calls:
                    lines.append(f"GetCertificate {body}")
                print("\n".join(lines))
                return 1
            print(
                "boyd setup did not install an unpinned ACM chain certificate as a "
                f"trust anchor for {HOST_OUTSIDE_BOYD}"
            )
            return 0
        finally:
            server.shutdown()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except HarnessError as exc:
        print(f"harness error: {exc}", file=sys.stderr)
        sys.exit(2)
