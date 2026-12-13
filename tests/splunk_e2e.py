"""Exercise a Splunk-scheduled Cisco IQ input against an isolated HTTPS fixture."""
import argparse
from collections import Counter
from contextlib import contextmanager
import fcntl
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from urllib.parse import quote, urlencode

import mock_cisco_iq as fixture
from package_check import APP_ID, ROOT, package_path
from splunk_smoke import (
    HOST, UI_CHECK, SplunkRESTError, Target, clean, splunk_request, start_container, verify_input,
    verify_installed_archive, verify_web, wait_until_ready,
)

CISCO_HOSTS = ("us-west-2.iq.cisco.com", "eu-central-1.iq.cisco.com", "ap-southeast-2.iq.cisco.com")
STATE_DIR = ROOT / "dist/.splunk-e2e"
E2E = Target(
    "ciscoiqta-splunk-e2e", 18100, 18189, STATE_DIR / "admin-password",
    loopback_hosts=CISCO_HOSTS, cleanup_target="splunk-e2e-clean",
)
INDEX = "cisco_iq_e2e"
APP_NS = f"/servicesNS/nobody/{APP_ID}"
STANZAS = f"{APP_NS}/data/inputs/cisco_iq"
CREDENTIALS = f"{APP_NS}/storage/passwords"
SEARCH_JOBS = f"/servicesNS/admin/{APP_ID}/search/jobs"
TRUST_FILE = "/opt/splunk/openssl/cert.pem"

FEED_TYPES = {
    fixture.ASSET_PATH: "asset",
    "/api/asset/v1/coverages": "coverage",
    "/api/assessment/v1/findings": "finding",
    "/api/product/v1/hardwareEndOfLifeBulletins": "lifecycle",
    "/api/product/v1/softwareEndOfLifeBulletins": "lifecycle",
    "/api/system/v1/procedureDefs": "procedure",
    "/api/product/v1/securityAdvisories": "advisory",
    "/api/product/v1/fieldNotices": "field_notice",
}


def docker(*args, **options):
    return subprocess.run(["docker", *args], check=True, **options)


def inside(*args, user="splunk", **options):
    return docker("exec", "-i", "--user", user, E2E.container, *args, **options)


def write_in_container(path, data, user="splunk"):
    inside("sh", "-c", 'umask 077; cat > "$1"', "sh", path, input=data, user=user)


def generate_certificate(directory):
    config = directory / "openssl.cnf"
    config.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=extensions\nprompt=no\n"
        f"[dn]\nCN={CISCO_HOSTS[0]}\n"
        "[extensions]\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        f"subjectAltName=DNS:{CISCO_HOSTS[0]}\n"
    )
    cert, key = directory / "mock.pem", directory / "mock.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-config", str(config), "-out", str(cert), "-keyout", str(key)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    return cert.read_bytes(), key.read_bytes()


@contextmanager
def mock_api(run_id, token):
    work = f"/tmp/ciscoiqta-{run_id}"
    pidfile = f"{work}/mock.pid"
    inside("mkdir", "-m", "700", work)
    # Keep the mock certificate in the dedicated container's bundled Python
    # trust path. Preserve any original file and remove the mock trust on exit.
    prior = inside("sh", "-c", 'if test -f "$1"; then cat "$1"; fi', "sh", TRUST_FILE,
                   stdout=subprocess.PIPE).stdout
    try:
        with tempfile.TemporaryDirectory(prefix="ciscoiqta-tls-") as directory:
            cert, key = generate_certificate(Path(directory))
        system_cas = inside("cat", "/etc/pki/tls/certs/ca-bundle.crt", stdout=subprocess.PIPE).stdout
        write_in_container(TRUST_FILE, (prior or system_cas) + b"\n" + cert)
        write_in_container(f"{work}/mock.pem", cert)
        write_in_container(f"{work}/mock.key", key)
        write_in_container(f"{work}/mock_cisco_iq.py", Path(fixture.__file__).read_bytes())
        # Pass only a generated test token to the server, through stdin.
        write_in_container(f"{work}/token", token.encode())
        docker(
            "exec", "-d", "--user", "splunk", E2E.container, "sh", "-c",
            'cd "$1" && CISCO_IQ_MOCK_TOKEN="$(cat token)" exec /opt/splunk/bin/splunk cmd python3 '
            'mock_cisco_iq.py --certfile mock.pem --keyfile mock.key --pid-file mock.pid >mock.log 2>&1',
            "sh", work,
        )
        for _ in range(30):
            probe = subprocess.run(
                ["docker", "exec", "--user", "splunk", E2E.container, "curl", "--silent",
                 "--fail", "--max-time", "2", "--noproxy", "*", "--cacert", f"{work}/mock.pem",
                 f"https://{CISCO_HOSTS[0]}/healthz"], capture_output=True,
            )
            if probe.returncode == 0 and json.loads(probe.stdout)["status"] == "ok":
                break
            time.sleep(1)
        else:
            raise RuntimeError("The mock API failed its HTTPS readiness probe through the Cisco hostname")
        yield
    except Exception:
        inside("sh", "-c", 'if test -f "$1"; then tail -n 20 "$1"; fi', "sh", f"{work}/mock.log")
        raise
    finally:
        inside("sh", "-c", 'if test -s "$1"; then kill "$(cat "$1")" 2>/dev/null || true; fi', "sh", pidfile)
        if prior:
            write_in_container(TRUST_FILE, prior)
        else:
            inside("rm", "-f", TRUST_FILE)
        inside("rm", "-rf", "--", work)


def request(password, path, method="GET", form=None, timeout=10):
    return splunk_request(path, password, E2E, method=method, form=form, timeout=timeout)


def ensure_index(password):
    try:
        request(password, f"/services/data/indexes/{INDEX}")
    except SplunkRESTError as exc:
        if exc.status != 404:
            raise
        request(password, "/services/data/indexes", "POST", {"name": INDEX})


def remove_if_present(password, path):
    try:
        request(password, path, "DELETE")
    except SplunkRESTError as exc:
        if exc.status != 404:
            raise


def use_setup_screen(password, account, token, *args):
    subprocess.run(
        ["node", str(UI_CHECK / "setup.mjs"), *args],
        env={
            **os.environ,
            "SPLUNK_SMOKE_WEB_URL": f"http://{HOST}:{E2E.web_port}",
            "SPLUNK_SMOKE_PASSWORD": password,
            "SPLUNK_E2E_ACCOUNT": account,
            "SPLUNK_E2E_INDEX": INDEX,
            "SPLUNK_E2E_TOKEN": token,
        },
        check=True,
    )


@contextmanager
def configured_input(password, account, token):
    def matching():
        return [
            entry for entry in request(password, f"{STANZAS}?count=0")["entry"]
            if entry["content"].get("account") == account
            and entry["name"].startswith("cisco_iq_setup_")
        ]

    try:
        use_setup_screen(password, account, token)
        entries = matching()
        if len(entries) != 1 or entries[0]["content"].get("index") != INDEX:
            raise RuntimeError("The setup screen did not create one input in the expected index")
        yield f"{STANZAS}/{quote(entries[0]['name'], safe='')}"
    finally:
        for entry in matching():
            remove_if_present(password, f"{STANZAS}/{quote(entry['name'], safe='')}")
            name = entry["content"].get("credential_name", "")
            if name.startswith("cisco_iq_setup_"):
                remove_if_present(password, f"{CREDENTIALS}/{quote(f':{name}:', safe='')}")


def indexed_events(password, account):
    search = f'search index="{INDEX}" source="cisco_iq://{account}" earliest=-30m | table sourcetype _raw'
    result = request(password, SEARCH_JOBS, "POST", {"search": search, "exec_mode": "oneshot"}, timeout=30)
    errors = [message["text"] for message in result.get("messages", []) if message["type"] in {"ERROR", "FATAL"}]
    if errors:
        raise RuntimeError(f"Splunk event search failed: {errors}")
    return [(row["sourcetype"], json.loads(row["_raw"])) for row in result.get("results", [])]


def wait_for_events(password, account):
    counts = fixture.expected_counts()
    expected = sum(counts.values()) + len(counts)
    deadline = time.monotonic() + 120
    events = []
    while time.monotonic() < deadline:
        events = indexed_events(password, account)
        failures = [row for kind, row in events if kind == "cisco:ig:collection" and row["status"] != "success"]
        if failures:
            details = [(row["source_endpoint"], row["status"], row.get("error")) for row in failures]
            raise RuntimeError(f"Collector reported unsuccessful feed runs: {details}")
        if len(events) >= expected:
            break
        time.sleep(3)
    if len(events) != expected:
        raise RuntimeError(f"Expected {expected} indexed events, received {len(events)}")
    if {row["account"] for _, row in events} != {account} or {row["region"] for _, row in events} != {"US"}:
        raise RuntimeError("Indexed event account or region did not match the test run")
    health_rows = [row for kind, row in events if kind == "cisco:ig:collection"]
    records = [(kind, row) for kind, row in events if kind != "cisco:ig:collection"]
    if Counter(row["source_endpoint"] for row in health_rows) != Counter(counts.keys()):
        raise RuntimeError("Expected one successful health event for each fixture endpoint")
    if Counter(row["source_endpoint"] for _, row in records) != Counter(counts):
        raise RuntimeError("Indexed record counts did not match the mock feeds")
    for health in health_rows:
        path = health["source_endpoint"]
        want_pages = 2 if path == fixture.ASSET_PATH else 1
        if (health["records"], health["pages"], health["collection_complete"]) != (counts[path], want_pages, True):
            raise RuntimeError(f"Wrong record count, page count, or completeness for {path}")
        matching = [(kind, row) for kind, row in records if row["source_endpoint"] == path]
        for kind, row in matching:
            if (kind != f"cisco:ig:{FEED_TYPES[path]}" or row["snapshot_id"] != health["snapshot_id"]
                    or row["collection_complete"] is not True):
                raise RuntimeError(f"Incorrect sourcetype, snapshot, or completeness for {path}")
    if {row["asset_id"] for kind, row in records if kind == "cisco:ig:asset"} != {asset["id"] for asset in fixture.ASSETS}:
        raise RuntimeError("The two distinct paginated asset records were not indexed")
    print(f"PASS {len(records)} records and {len(health_rows)} successful collection events across {len(counts)} feeds", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clean", action="store_true", help="Remove the dedicated E2E container and its volumes")
    args = parser.parse_args()
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        with (STATE_DIR / "run.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.clean:
                clean(E2E)
                return
            package = package_path()
            password = start_container(package, E2E)
            print(f"Splunk Enterprise {wait_until_ready(password, E2E)} is ready", flush=True)
            verify_installed_archive(package, E2E)
            verify_input(password, E2E)
            ensure_index(password)
            account = "e2e_" + secrets.token_hex(8)
            token = secrets.token_urlsafe(32)
            with mock_api(account, token), configured_input(password, account, token) as stanza:
                wait_for_events(password, account)
                request(password, f"{stanza}/disable", "POST", {})
                before = request(password, stanza)["entry"][0]["content"]
                use_setup_screen(password, account, token, "--edit")
                after = request(password, stanza)["entry"][0]["content"]
                if (str(after["interval"]) != "7200"
                        or after["credential_name"] != before["credential_name"]
                        or after["disabled"] not in (True, 1, "1", "true")):
                    raise RuntimeError("The setup screen did not preserve the saved token and disabled state during edit")
                use_setup_screen(password, account, secrets.token_urlsafe(32), "--rotate")
                rotated = request(password, stanza)["entry"][0]["content"]
                if rotated["credential_name"] == after["credential_name"]:
                    raise RuntimeError("The setup screen did not rotate the stored credential")
                previous = f"{CREDENTIALS}/{quote(':' + after['credential_name'] + ':', safe='')}"
                try:
                    request(password, previous)
                except SplunkRESTError as exc:
                    if exc.status != 404:
                        raise
                else:
                    raise RuntimeError("The setup screen left the previous credential behind")
            verify_web(password, E2E, {
                "SPLUNK_E2E_INDEX": INDEX,
                "SPLUNK_E2E_ACCOUNT": account,
                "SPLUNK_E2E_EXPECTED": json.dumps({
                    "cisco_iq_inventory": {"By model": [asset["model"] for asset in fixture.ASSETS]},
                    "cisco_iq_lifecycle": {"Lifecycle milestones": [
                        fixture.HARDWARE_LIFECYCLE[0]["bulletinNumber"],
                        fixture.SOFTWARE_LIFECYCLE[0]["bulletinNumber"],
                    ]},
                    "cisco_iq_findings": {"Recent findings": [fixture.FINDINGS[0]["headline"]]},
                    "cisco_iq_collection_health": {"Latest state": [account, "current"]},
                }),
            })
            query = urlencode({"form.index": INDEX, "form.account": account})
            print(f"Indexed run: {account}. Inspect at http://{HOST}:{E2E.web_port}/en-US/app/{APP_ID}/cisco_iq_inventory?{query}")
    except (OSError, RuntimeError, subprocess.CalledProcessError, http.client.HTTPException) as exc:
        parser.exit(1, f"Splunk E2E test failed: {exc}\n")


if __name__ == "__main__":
    main()
