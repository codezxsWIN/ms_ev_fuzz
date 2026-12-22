"""Run ChargeFuzz ws_attacks against a local OCPP.Core (dallmann-consulting)
server. Localhost only. Expects the precompiled release extracted at
~/workspace/tools/ocpp-core/app and a portable ASP.NET Core runtime at
~/workspace/tools/dotnet10 (see PRODUCTION_TARGETS.md for download commands).

Seeds STATION-A/STATION-B + TAG-A into the bundled SQLite DB, patches
appsettings.json to SQLite + 127.0.0.1:18081, starts the server, fuzzes
ws://127.0.0.1:18081/OCPP, then kills the server. Prints JSON results.
Run with the chargefuzz venv (has websockets): .venv/bin/python lab/run_ocpp_core.py
"""
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time

HOME = os.path.expanduser("~")
APP = os.path.join(HOME, "workspace/tools/ocpp-core/app")
SERVER_DIR = os.path.join(APP, "OCPP.Core.Server")
DB = os.path.join(APP, "SQLite/OCPP.Core.sqlite")
DOTNET = os.path.join(HOME, "workspace/tools/dotnet10/dotnet")
PORT = 18081
URL = f"ws://127.0.0.1:{PORT}/OCPP"
sys.path.insert(0, os.path.join(HOME, "workspace/chargefuzz"))


def patch_config():
    path = os.path.join(SERVER_DIR, "appsettings.json")
    text = open(path).read()
    text = re.sub(r'//"SQLite": "[^"]*"', '"SQLite": "Filename=../SQLite/OCPP.Core.sqlite;"', text)
    text = text.replace('"Url": "http://0.0.0.0:8081"', f'"Url": "http://127.0.0.1:{PORT}"')
    text = text.replace('"Url": "https://localhost:8091"', '"Url": "https://127.0.0.1:18091"')
    open(path, "w").write(text)


def seed():
    con = sqlite3.connect(DB)
    for cp in ("STATION-A", "STATION-B"):
        con.execute("INSERT OR IGNORE INTO ChargePoint (ChargePointId, Name) VALUES (?, ?)", (cp, cp))
    con.execute("INSERT OR IGNORE INTO ChargeTags (TagId, TagName, Blocked) VALUES ('TAG-A', 'lab tag', 0)")
    con.commit()
    con.close()


def wait_port(timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=2):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def main():
    patch_config()
    seed()
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", ASPNETCORE_ENVIRONMENT="Production")
    log = open("/tmp/ocpp-core-server.log", "w")
    proc = subprocess.Popen([DOTNET, "OCPP.Core.Server.dll"], cwd=SERVER_DIR,
                            stdout=log, stderr=subprocess.STDOUT, env=env)
    try:
        if not wait_port():
            print(json.dumps({"error": "server did not open port", "log_tail": open("/tmp/ocpp-core-server.log").read()[-2000:]}))
            return 1
        time.sleep(2)
        from chargefuzz.ws_attacks import run_ws_attacks
        results = run_ws_attacks(URL)
        print(json.dumps({"target": "OCPP.Core V1.9.0", "url": URL, "results": results}, indent=2))
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


if __name__ == "__main__":
    raise SystemExit(main())
