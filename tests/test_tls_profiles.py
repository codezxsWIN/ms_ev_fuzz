import asyncio
import logging
import stat
import subprocess

import pytest
import websockets.exceptions

from chargefuzz.mock_csms import MockCSMS
from chargefuzz.tls_profiles import (
    check_downgrade,
    connect_profile,
    generate_ca,
    generate_self_signed_cert,
    generate_signed_cert,
    serve_profile,
    server_port,
)

# TLS handshake failures from the plaintext/missing-cert probes are expected.
logging.getLogger("websockets").setLevel(logging.CRITICAL)

PASSWORD = "lab-secret"


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    ca = generate_ca(d)
    return {
        "dir": d,
        "server": generate_self_signed_cert(d),
        "ca": ca,
        "ca_server": generate_signed_cert(d, "ca-server", ca, "localhost"),
        "client": generate_signed_cert(d, "client", ca, "STATION-A"),
    }


async def _boot(client, station_id):
    return await client.call(
        "BootNotification",
        {"chargeBoxId": station_id, "chargePointVendor": "T",
         "chargePointModel": "M"},
    )


def _assert_boot_ok(reply):
    assert reply[0] == 3 and reply[2]["status"] == "Accepted", reply


def test_generate_self_signed_cert(tmp_path):
    bundle = generate_self_signed_cert(tmp_path)
    assert bundle.cert_path.exists() and bundle.key_path.exists()
    assert stat.S_IMODE(bundle.key_path.stat().st_mode) == 0o600
    text = subprocess.run(
        ["openssl", "x509", "-in", str(bundle.cert_path), "-noout", "-text"],
        capture_output=True, text=True, check=True,
    ).stdout
    assert "127.0.0.1" in text and "localhost" in text


def test_profile1_auth_accept_and_reject():
    async def go():
        server = await serve_profile(
            "127.0.0.1", 0, MockCSMS(secure=True), profile=1,
            password=PASSWORD)
        url = f"ws://127.0.0.1:{server_port(server)}"
        try:
            async with await connect_profile(
                    url, "STATION-A", password=PASSWORD) as c:
                _assert_boot_ok(await _boot(c, "STATION-A"))
            # Wrong password, no auth, and username != station id: all 401.
            for kwargs in ({"password": "wrong"}, {},
                           {"password": PASSWORD, "username": "OTHER"}):
                with pytest.raises(websockets.exceptions.InvalidStatus) as ei:
                    await connect_profile(url, "STATION-A", **kwargs)
                assert ei.value.response.status_code == 401
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(go())


def test_profile2_wss_auth_roundtrip(certs):
    async def go():
        server = await serve_profile(
            "127.0.0.1", 0, MockCSMS(secure=True), profile=2,
            password=PASSWORD, cert=certs["server"])
        port = server_port(server)
        url = f"wss://127.0.0.1:{port}"
        try:
            async with await connect_profile(
                    url, "STATION-A", password=PASSWORD,
                    verify=certs["server"].cert_path) as c:
                _assert_boot_ok(await _boot(c, "STATION-A"))
            for kwargs in ({"password": "wrong"}, {}):
                with pytest.raises(websockets.exceptions.InvalidStatus) as ei:
                    await connect_profile(
                        url, "STATION-A", verify=False, **kwargs)
                assert ei.value.response.status_code == 401
            # Plaintext to the TLS port must not get an OCPP session.
            with pytest.raises(Exception):
                await connect_profile(
                    f"ws://127.0.0.1:{port}", "STATION-A",
                    password=PASSWORD, timeout=2.0)
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(go())


def test_profile3_mtls(certs):
    async def go():
        server = await serve_profile(
            "127.0.0.1", 0, MockCSMS(secure=True), profile=3,
            cert=certs["ca_server"], ca_cert=certs["ca"].cert_path)
        url = f"wss://127.0.0.1:{server_port(server)}"
        try:
            async with await connect_profile(
                    url, "STATION-A", verify=certs["ca"].cert_path,
                    client_cert=certs["client"]) as c:
                _assert_boot_ok(await _boot(c, "STATION-A"))
            # No client certificate: handshake/session must fail.
            with pytest.raises(Exception):
                client = await connect_profile(
                    url, "STATION-B", verify=certs["ca"].cert_path,
                    timeout=2.0)
                try:
                    await _boot(client, "STATION-B")
                finally:
                    await client.close()
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(go())


def test_downgrade_finding_when_plain_ws_allowed():
    async def go():
        # Profile 1 (plaintext + auth) where profile 2 is required.
        server = await serve_profile(
            "127.0.0.1", 0, MockCSMS(secure=True), profile=1,
            password=PASSWORD)
        try:
            finding = await check_downgrade(
                "127.0.0.1", server_port(server), station_id="STATION-A",
                password=PASSWORD, required_profile=2)
            assert finding is not None
            assert finding["type"] == "tls_downgrade"
            assert finding["severity"] == "high"
            assert finding["required_profile"] == 2
            assert "Accepted" in finding["evidence"]
            # Even without credentials, a 401 over cleartext proves the
            # plaintext endpoint exists.
            finding2 = await check_downgrade(
                "127.0.0.1", server_port(server), station_id="STATION-A",
                required_profile=2)
            assert finding2 is not None and "401" in finding2["evidence"]
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(go())


def test_downgrade_no_finding_when_tls_only(certs):
    async def go():
        server = await serve_profile(
            "127.0.0.1", 0, MockCSMS(secure=True), profile=2,
            password=PASSWORD, cert=certs["server"])
        try:
            assert await check_downgrade(
                "127.0.0.1", server_port(server), station_id="STATION-A",
                password=PASSWORD, required_profile=2,
                timeout=2.0) is None
            # Plaintext allowed at required profile 1: no probe, no finding.
            assert await check_downgrade(
                "127.0.0.1", server_port(server),
                required_profile=1) is None
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(go())


def test_localhost_guard_and_validation(certs):
    async def go():
        with pytest.raises(ValueError):
            await connect_profile("wss://example.com:443", "STATION-A")
        with pytest.raises(ValueError):
            await serve_profile("example.com", 0, MockCSMS(), profile=0)
        with pytest.raises(ValueError):
            await check_downgrade("example.com", 443)
        with pytest.raises(ValueError):  # profile 2 without cert
            await serve_profile("127.0.0.1", 0, MockCSMS(), profile=2,
                                password=PASSWORD)
        with pytest.raises(ValueError):  # profile 1 without password
            await serve_profile("127.0.0.1", 0, MockCSMS(), profile=1)
        with pytest.raises(ValueError):  # profile 3 without CA
            await serve_profile("127.0.0.1", 0, MockCSMS(), profile=3,
                                cert=certs["server"])
    asyncio.run(go())
