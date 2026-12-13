"""Install the built TA in local Splunk Enterprise and smoke test its input and views."""
import argparse
import base64
from dataclasses import dataclass
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tarfile
import time
from urllib.parse import urlencode

from package_check import APP_FILES, APP_ID, ROOT, package_path

IMAGE = "splunk/splunk@sha256:9280f9ce267b212e5596aa1832cdfd3f9be886c378da35ebc87499323ee447a4"
APP_DIRECTORY = f"/opt/splunk/etc/apps/{APP_ID}"
UI_CHECK = ROOT / "tests/splunk_smoke_ui"
HOST = "127.0.0.1"
INPUTS = {"default", "reference_catalogs"}


@dataclass(frozen=True)
class Target:
    container: str
    web_port: int
    api_port: int
    password_file: Path
    loopback_hosts: tuple = ()
    cleanup_target: str = "splunk-smoke-clean"


SMOKE = Target("ciscoiqta-splunk-test", 18000, 18089, ROOT / "dist/.splunk-smoke/admin-password")


def inspect_container(target=SMOKE):
    result = subprocess.run(
        ["docker", "container", "inspect", target.container], capture_output=True, text=True
    )
    if result.returncode:
        if "No such" in result.stderr:
            return None
        raise RuntimeError(result.stderr.strip())
    return json.loads(result.stdout)[0]


def package_mount(container):
    for mount in container["Mounts"]:
        source = Path(mount["Source"])
        if (
            mount["Destination"] == f"/tmp/{source.name}"
            and source.name.startswith(f"{APP_ID}-")
            and source.suffix == ".spl"
            and mount["Type"] == "bind"
            and not mount["RW"]
        ):
            return source
    return None


def start_container(package, target=SMOKE):
    image = os.environ.get("SPLUNK_SMOKE_IMAGE", IMAGE)
    platform = os.environ.get("SPLUNK_SMOKE_PLATFORM", "linux/amd64")
    container = inspect_container(target)
    if container is not None:
        ports = container["HostConfig"]["PortBindings"]
        expected_ports = {
            "8000/tcp": [{"HostIp": HOST, "HostPort": str(target.web_port)}],
            "8089/tcp": [{"HostIp": HOST, "HostPort": str(target.api_port)}],
        }
        expected_hosts = {f"{host}:127.0.0.1" for host in target.loopback_hosts}
        actual_hosts = set(container["HostConfig"].get("ExtraHosts") or [])
        if (package_mount(container) != package or container["Config"]["Image"] != image
                or ports != expected_ports or actual_hosts != expected_hosts):
            raise RuntimeError(
                f"{target.container} uses a different package, image, or network configuration. "
                f"Run make {target.cleanup_target} before recreating it."
            )
        if not target.password_file.is_file():
            raise RuntimeError(
                f"Missing {target.password_file}. Run make {target.cleanup_target} before recreating the container."
            )
        if not container["State"]["Running"]:
            subprocess.run(["docker", "start", target.container], check=True)
        return target.password_file.read_text().strip()

    target.password_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not target.password_file.exists():
        with os.fdopen(os.open(target.password_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
            stream.write("Aa1!" + secrets.token_urlsafe(24) + "\n")
    password = target.password_file.read_text().strip()
    archive_mount = f"/tmp/{package.name}"
    network_args = []
    for host in target.loopback_hosts:
        network_args.extend(("--add-host", f"{host}:127.0.0.1"))
    if target.loopback_hosts:
        no_proxy = ",".join(("localhost", HOST, *target.loopback_hosts))
        for name in ("NO_PROXY", "no_proxy"):
            network_args.extend(("--env", f"{name}={no_proxy}"))
    subprocess.run(
        [
            "docker", "run", "-d", "--name", target.container, "--platform", platform,
            "--publish", f"{HOST}:{target.web_port}:8000", "--publish", f"{HOST}:{target.api_port}:8089",
            "--mount", f"type=bind,source={package},target={archive_mount},readonly",
            "--env", "SPLUNK_START_ARGS=--accept-license",
            "--env", "SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com",
            "--env", "SPLUNK_PASSWORD", "--env", f"SPLUNK_APPS_URL={archive_mount}", *network_args, image,
        ],
        env={**os.environ, "SPLUNK_PASSWORD": password},
        check=True,
    )
    return password


class SplunkRESTError(RuntimeError):
    def __init__(self, status, path):
        super().__init__(f"Splunk REST returned HTTP {status} for {path}")
        self.status = status


def splunk_request(path, password, target=SMOKE, method="GET", form=None, timeout=10):
    # The test image serves its self-signed management certificate on loopback.
    context = ssl._create_unverified_context()
    connection = http.client.HTTPSConnection(HOST, target.api_port, timeout=timeout, context=context)
    auth = base64.b64encode(f"admin:{password}".encode()).decode()
    url = path + ("&" if "?" in path else "?") + "output_mode=json"
    try:
        headers = {"Authorization": f"Basic {auth}"}
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request(method, url, body=urlencode(form) if form is not None else None, headers=headers)
        response = connection.getresponse()
        data = response.read()
        if not 200 <= response.status < 300:
            raise SplunkRESTError(response.status, path)
        return json.loads(data) if data else None
    finally:
        connection.close()


def splunk_rest(path, password, target=SMOKE):
    return splunk_request(path, password, target)["entry"]


def wait_until_ready(password, target=SMOKE):
    deadline = time.monotonic() + int(os.environ.get("SPLUNK_SMOKE_TIMEOUT", "300"))
    last_error = "initializing"
    print(f"Waiting for {target.container} to finish provisioning", flush=True)
    while time.monotonic() < deadline:
        container = inspect_container(target)
        if not container or not container["State"]["Running"]:
            raise RuntimeError(f"{target.container} stopped during provisioning. See docker logs {target.container}.")
        health = container["State"].get("Health", {}).get("Status")
        if health in (None, "healthy"):
            try:
                version = splunk_rest("/services/server/info", password, target)[0]["content"]["version"]
                kv_store = splunk_rest("/services/kvstore/status", password, target)[0]["content"]["current"]
                # Splunk Web uses KV Store for dashboard navigation even with no TA data.
                if kv_store["status"] == "ready":
                    return version
                last_error = f"Splunk KV Store status {kv_store['status']}"
            except (OSError, RuntimeError, ValueError, http.client.HTTPException) as exc:
                last_error = str(exc)
        else:
            last_error = f"Docker health status {health}"
        time.sleep(3)
    raise RuntimeError(f"Splunk did not become ready ({last_error}). See docker logs {target.container}.")


def verify_installed_archive(package, target=SMOKE):
    installed_tar = subprocess.check_output(
        ["docker", "exec", "--user", "splunk", target.container, "tar", "-C", APP_DIRECTORY, "-cf", "-", *APP_FILES]
    )
    checksum = hashlib.sha1(package.read_bytes()).hexdigest()
    install_metadata = f"install_source_checksum = {checksum}\n".encode()
    with tarfile.open(package, "r:gz") as source, tarfile.open(fileobj=io.BytesIO(installed_tar)) as installed:
        for name in APP_FILES:
            with source.extractfile(f"{APP_ID}/{name}") as expected, installed.extractfile(name) as actual:
                actual_bytes = actual.read()
                if name == "default/app.conf":
                    # Splunk records the hash of the uploaded archive during installation.
                    actual_bytes = actual_bytes.replace(install_metadata, b"", 1)
                if actual_bytes != expected.read():
                    raise RuntimeError(
                        f"Installed {name} differs from {package.name}. Run make {target.cleanup_target} and retry."
                    )
        if not installed.getmember("bin/cisco_iq.py").mode & 0o111:
            raise RuntimeError("The installed input script is not executable.")
    print(f"Installed package matches {package.name} ({len(APP_FILES)} files)", flush=True)


def verify_input(password, target=SMOKE):
    scheme = splunk_rest("/services/data/modular-inputs/cisco_iq", password, target)[0]
    arguments = scheme["content"]["endpoint"]["args"]
    required = {
        "account", "region", "credential_name", "endpoints", "page_size", "max_pages",
        "timeout", "retries", "max_spool_bytes", "splunk_ca_file",
    }
    if scheme["name"] != "cisco_iq" or scheme["content"]["title"] != "Cisco IQ" or not required <= arguments.keys():
        raise RuntimeError("Splunk did not register the expected Cisco IQ modular input scheme")
    inputs = splunk_rest(f"/servicesNS/nobody/{APP_ID}/data/inputs/cisco_iq?count=0", password, target)
    stanzas = {entry["name"]: entry["content"] for entry in inputs}
    if not INPUTS <= stanzas.keys():
        raise RuntimeError(f"Splunk is missing packaged Cisco IQ input stanzas: {sorted(INPUTS - stanzas.keys())}")
    if any(stanzas[name]["disabled"] not in (True, 1, "1", "true") for name in INPUTS):
        raise RuntimeError("A packaged Cisco IQ input stanza is enabled")
    print(f"Cisco IQ modular input registered with all {len(required)} custom arguments. Both packaged stanzas are disabled.", flush=True)


def verify_web(password, target=SMOKE, extra_env=None):
    env = {
        **os.environ,
        **(extra_env or {}),
        "SPLUNK_SMOKE_WEB_URL": f"http://{HOST}:{target.web_port}",
        "SPLUNK_SMOKE_PASSWORD": password,
    }
    subprocess.run(["node", str(UI_CHECK / "check.mjs")], env=env, check=True)


def clean(target=SMOKE):
    container = inspect_container(target)
    if container is None:
        return
    mount = package_mount(container)
    if not mount or mount.parent != package_path().parent:
        raise RuntimeError(f"Refusing to remove an unrelated container named {target.container}")
    subprocess.run(["docker", "rm", "-f", "-v", target.container], check=True)


def main():
    target = SMOKE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clean", action="store_true", help="Remove the local test container and its Docker volumes")
    args = parser.parse_args()
    try:
        if args.clean:
            clean()
            return
        package = package_path()
        if not package.is_file():
            raise RuntimeError("Run make package first")
        password = start_container(package)
        version = wait_until_ready(password)
        print(f"Splunk Enterprise {version} is ready", flush=True)
        verify_installed_archive(package)
        verify_input(password)
        verify_web(password)
        print(f"Splunk Web remains available at http://{HOST}:{target.web_port}", flush=True)
        print(f"Read the local admin password from {target.password_file.relative_to(ROOT)}")
    except (OSError, RuntimeError, subprocess.CalledProcessError, http.client.HTTPException) as exc:
        parser.exit(1, f"Splunk smoke test failed: {exc}\n")


if __name__ == "__main__":
    main()
