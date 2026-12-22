"""OCPP 1.6J security profiles / TLS (local lab only).

Profiles (OCPP 1.6 security whitepaper):
  0: ws://  no authentication
  1: ws://  HTTP Basic auth (username = charge point identity, i.e. the
            station id in the URL path; password = authorization key)
  2: wss:// TLS + HTTP Basic auth
  3: wss:// TLS + required client certificate (mTLS); Basic auth is also
            enforced if a password/credentials are supplied

Everything here is localhost-only by default: serve_profile /
connect_profile / check_downgrade all go through
transport.assert_local_url, so this module cannot be pointed at a real
charger or CSMS unless a caller explicitly passes allow_remote=True
(the CLI only does that behind --i-have-written-permission). Certificates are throwaway
lab material generated with the openssl CLI (the `cryptography` package is
not a dependency); never reuse them outside a local test.
"""

import asyncio
import base64
import binascii
import hmac
import json
import ssl
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Union
from urllib.parse import quote, unquote

import websockets
from websockets.datastructures import Headers
from websockets.http11 import Response

from chargefuzz.transport import OCPPClient, assert_local_url

__all__ = [
    "CertBundle",
    "generate_self_signed_cert",
    "generate_ca",
    "generate_signed_cert",
    "serve_profile",
    "server_port",
    "connect_profile",
    "check_downgrade",
]


@dataclass(frozen=True)
class CertBundle:
    cert_path: Path
    key_path: Path


def _run_openssl(args):
    result = subprocess.run(
        ["openssl", *args], capture_output=True, text=True, timeout=30
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"openssl {' '.join(args[:2])} failed: {result.stderr.strip()}"
        )


def _prep(directory, name):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    return directory, directory / f"{name}.crt", directory / f"{name}.key"


def generate_self_signed_cert(directory, name="server",
                              common_name="localhost", days=2):
    """Self-signed server cert (SAN localhost/127.0.0.1) via openssl.

    Suitable for profile 2 and as the trust anchor a client verifies
    against (verify=<cert_path>). Key file is chmod 0600.
    """
    directory, cert_path, key_path = _prep(directory, name)
    _run_openssl([
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key_path), "-out", str(cert_path),
        "-days", str(days), "-subj", f"/CN={common_name}",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
        "-addext", "extendedKeyUsage=serverAuth,clientAuth",
    ])
    key_path.chmod(0o600)
    return CertBundle(cert_path=cert_path, key_path=key_path)


def generate_ca(directory, name="ca", days=2):
    """Throwaway lab CA (CA:TRUE) for signing profile-3 client certs."""
    directory, cert_path, key_path = _prep(directory, name)
    _run_openssl([
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key_path), "-out", str(cert_path),
        "-days", str(days), "-subj", "/CN=ChargeFuzz Lab CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    ])
    key_path.chmod(0o600)
    return CertBundle(cert_path=cert_path, key_path=key_path)


def generate_signed_cert(directory, name, ca, common_name, days=2):
    """Cert signed by lab CA `ca` (server or client; SAN localhost/127.0.0.1)."""
    directory, cert_path, key_path = _prep(directory, name)
    csr_path = directory / f"{name}.csr"
    ext_path = directory / f"{name}.ext"
    ext_path.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth,clientAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    _run_openssl([
        "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key_path), "-out", str(csr_path),
        "-subj", f"/CN={common_name}",
    ])
    _run_openssl([
        "x509", "-req", "-in", str(csr_path),
        "-CA", str(ca.cert_path), "-CAkey", str(ca.key_path),
        "-CAcreateserial", "-out", str(cert_path),
        "-days", str(days), "-sha256", "-extfile", str(ext_path),
    ])
    key_path.chmod(0o600)
    csr_path.unlink(missing_ok=True)
    return CertBundle(cert_path=cert_path, key_path=key_path)


def _host_url(scheme, host, port):
    shown = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{scheme}://{shown}:{port}"


def _station_from_path(path):
    if not path:
        return ""
    return unquote(path.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1])


def _unauthorized():
    return Response(
        401, "Unauthorized",
        Headers([("WWW-Authenticate", 'Basic realm="ocpp"'),
                 ("Content-Type", "text/plain")]),
        b"unauthorized\n",
    )


async def serve_profile(host, port, csms, profile, password=None,
                        credentials=None, cert=None, ca_cert=None):
    """Serve `csms` (MockCSMS-shaped: connect/handle/disconnect) at `profile`.

    host must be localhost/127.0.0.1/::1. port=0 picks an ephemeral port
    (read it back with server_port). Returns the websockets server; caller
    closes it (server.close(); await server.wait_closed()).
    """
    assert_local_url(_host_url("ws", host, port))
    if profile not in (0, 1, 2, 3):
        raise ValueError(f"profile must be 0-3, got {profile!r}")
    auth_required = profile in (1, 2) or (
        profile == 3 and (password is not None or credentials is not None)
    )
    if profile in (1, 2) and password is None and credentials is None:
        raise ValueError(f"profile {profile} requires password or credentials")
    if profile >= 2 and cert is None:
        raise ValueError(f"profile {profile} requires a cert CertBundle")
    if profile == 3 and ca_cert is None:
        raise ValueError("profile 3 requires ca_cert (client-cert trust anchor)")

    ssl_context = None
    if profile >= 2:
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_context.load_cert_chain(str(cert.cert_path), str(cert.key_path))
        if profile == 3:
            ssl_context.load_verify_locations(str(ca_cert))
            ssl_context.verify_mode = ssl.CERT_REQUIRED

    def process_request(connection, request):
        station_id = _station_from_path(request.path)
        if not station_id:
            return Response(400, "Bad Request",
                            Headers([("Content-Type", "text/plain")]),
                            b"missing station id\n")
        if not auth_required:
            return None
        header = request.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return _unauthorized()
        try:
            decoded = base64.b64decode(
                header[6:].strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return _unauthorized()
        user, sep, provided = decoded.partition(":")
        if not sep or user != station_id:
            return _unauthorized()
        expected = (credentials.get(station_id)
                    if credentials is not None else password)
        if expected is None or not hmac.compare_digest(
                provided.encode("utf-8"), expected.encode("utf-8")):
            return _unauthorized()
        return None

    async def handler(websocket):
        # Mirrors transport.serve_csms message handling.
        station_id = _station_from_path(websocket.request.path)
        if hasattr(csms, "connect") and callable(csms.connect):
            accepted = csms.connect(station_id)
            if asyncio.iscoroutine(accepted):
                accepted = await accepted
            if accepted is False:
                await websocket.close(1008, "Connection rejected")
                return
        try:
            async for raw in websocket:
                try:
                    msg = json.loads(raw)
                    if not isinstance(msg, list) or len(msg) != 4:
                        raise ValueError("frame must be a 4-element list")
                except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
                    await websocket.send(json.dumps(
                        [4, "unknown", "FormationViolation",
                         "invalid JSON", {}]))
                    continue
                reply = csms.handle(station_id, msg)
                if asyncio.iscoroutine(reply):
                    reply = await reply
                if reply is not None:
                    await websocket.send(json.dumps(reply))
        finally:
            if hasattr(csms, "disconnect") and callable(csms.disconnect):
                disc = csms.disconnect(station_id)
                if asyncio.iscoroutine(disc):
                    await disc

    return await websockets.serve(
        handler, host, port,
        subprotocols=["ocpp1.6"],
        ssl=ssl_context,
        process_request=process_request,
    )


def server_port(server):
    """Actual bound port of a serve_profile/serve_csms server."""
    return server.sockets[0].getsockname()[1]


async def connect_profile(url, station_id, password=None, username=None,
                          verify=True, client_cert=None, timeout=5.0,
                          allow_remote=False):
    """Connect as a charge point; returns transport.OCPPClient.

    url is the base (ws://127.0.0.1:PORT or wss://...); station_id is
    appended as the path. password=None sends no Authorization header
    (profile 0 / probing); otherwise Basic auth with username defaulting
    to station_id. For wss: verify=True uses system trust (self-signed
    lab certs will fail, as they should), verify=<path> trusts that
    cert/CA, verify=False disables verification (lab probing only).
    client_cert is a CertBundle for profile-3 mTLS.
    """
    assert_local_url(url, allow_remote=allow_remote)
    full_url = f"{url.rstrip('/')}/{quote(station_id, safe='')}"
    headers = {}
    if password is not None:
        user = username if username is not None else station_id
        token = base64.b64encode(
            f"{user}:{password}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"

    ssl_context = None
    if full_url.startswith("wss://"):
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
        if verify is False:
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
        elif isinstance(verify, (str, Path)):
            ssl_context.load_verify_locations(str(verify))
        # verify=True: PROTOCOL_TLS_CLIENT defaults (CERT_REQUIRED +
        # hostname check against system trust) already apply.
        if client_cert is not None:
            ssl_context.load_cert_chain(
                str(client_cert.cert_path), str(client_cert.key_path))

    websocket = await websockets.connect(
        full_url,
        subprotocols=["ocpp1.6"],
        additional_headers=headers or None,
        ssl=ssl_context,
        proxy=None,
        open_timeout=timeout,
        close_timeout=min(timeout, 5.0),
    )
    return OCPPClient(websocket, station_id, url=url, timeout=timeout,
                      allow_remote=allow_remote)


async def check_downgrade(host, port, station_id="downgrade-probe",
                          password=None, required_profile=2, timeout=3.0,
                          allow_remote=False):
    """Probe whether a target that should require TLS accepts plaintext ws.

    Returns a finding dict if a plain ws connection to host:port is
    accepted (or answered with an HTTP 401/403, which still proves a
    plaintext endpoint is listening), else None. Returns None without
    probing when required_profile < 2 (plaintext is allowed there).
    Localhost only.
    """
    if required_profile < 2:
        return None
    base_url = _host_url("ws", host, port)
    assert_local_url(base_url, allow_remote=allow_remote)
    probe_url = f"{base_url}/{quote(station_id, safe='')}"

    def finding(evidence):
        return {
            "type": "tls_downgrade",
            "severity": "high",
            "required_profile": required_profile,
            "probe_url": probe_url,
            "detail": (
                f"Target requires OCPP security profile {required_profile} "
                "(TLS) but a plaintext ws:// connection was accepted; "
                "credentials and OCPP traffic would cross the wire "
                "unencrypted."
            ),
            "evidence": evidence,
        }

    try:
        client = await connect_profile(
            base_url, station_id, password=password, timeout=timeout,
            allow_remote=allow_remote)
    except Exception as exc:  # noqa: BLE001 - probe: classify, don't raise
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status is None:
            status = getattr(exc, "status_code", None)
        if status in (401, 403):
            return finding(
                f"plaintext ws handshake answered HTTP {status} "
                "(auth demanded over cleartext)")
        return None
    try:
        try:
            reply = await client.call(
                "BootNotification",
                {"chargeBoxId": station_id,
                 "chargePointVendor": "ChargeFuzz",
                 "chargePointModel": "DowngradeProbe"},
                timeout=timeout,
            )
            evidence = f"plaintext ws BootNotification reply: {reply!r}"
        except Exception as exc:  # noqa: BLE001
            evidence = (f"plaintext ws connection accepted; "
                        f"BootNotification failed: {exc!r}")
        return finding(evidence)
    finally:
        await client.close()
