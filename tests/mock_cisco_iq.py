#!/usr/bin/env python3
"""Small HTTPS Cisco IQ API fixture for the Docker end-to-end smoke test.

The fixture is deliberately deterministic. It serves synthetic records only,
requires the expected bearer token and US region header, and implements the
cursor and Link pagination behavior used by the collector.
"""

from __future__ import annotations

import argparse
import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import signal
from typing import Any, Dict, List, Optional
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse


EXPECTED_TOKEN = os.environ.get("CISCO_IQ_MOCK_TOKEN")
REGION = "US"
ASSET_PATH = "/api/asset/v1/physicalAssets"
_MILESTONE_BASE = datetime.now(timezone.utc).date()


def _asset(asset_id: str, serial: str, hostname: str, model: str, status: str) -> Dict[str, Any]:
    return {
        "id": asset_id,
        "serial": serial,
        "hostname": hostname,
        "model": model,
        "managementIp": "192.0.2.10" if asset_id.endswith("001") else "192.0.2.11",
        "softwareVersion": "17.12.4",
        "status": status,
        "criticality": {"importance": "high", "role": "core"},
        "location": {"address": {"city": "Testville", "stateOrProvince": "CA", "country": "US"}},
        "lastTelemetryAt": "2026-12-13T20:00:00Z",
        "coverages": {
            "href": f"/api/asset/v1/physicalAssets/{asset_id}/coverages",
            "items": [{"href": "/api/asset/v1/coverages/coverage-001"}],
        },
    }


ASSETS = [
    _asset("asset-001", "SN-SMOKE-001", "smoke-core-01", "C9300-48P", "active"),
    _asset("asset-002", "SN-SMOKE-002", "smoke-edge-01", "C9200-24P", "active"),
]

COVERAGES = [
    {
        "id": "coverage-001",
        "asset": "/api/asset/v1/physicalAssets/asset-001",
        "status": "covered",
        "title": "Synthetic Cisco IQ coverage",
    }
]

FINDINGS = [
    {
        "id": "finding-001",
        "asset": "/api/asset/v1/physicalAssets/asset-001",
        "procedure": "/api/system/v1/procedureDefs/procedure-001",
        "result": "FAIL",
        "severity": "HIGH",
        "identifiedAt": "2026-12-13T19:30:00Z",
        "headline": "Synthetic high severity finding",
        "description": "Synthetic Cisco IQ finding for dashboard validation.",
        "recommendations": ["Apply the synthetic remediation."],
        "evidenceLogs": ["synthetic-evidence"],
    }
]

HARDWARE_LIFECYCLE = [
    {
        "id": "hardware-bulletin-001",
        "bulletinNumber": "HW-SMOKE-001",
        "productId": "C9300",
        "title": "Synthetic hardware lifecycle bulletin",
        "milestones": {"lastDateOfSupport": (_MILESTONE_BASE + timedelta(days=30)).isoformat() + "T00:00:00Z"},
    }
]

SOFTWARE_LIFECYCLE = [
    {
        "id": "software-bulletin-001",
        "bulletinNumber": "SW-SMOKE-001",
        "productId": "IOS-XE",
        "softwareType": "IOS-XE",
        "majorSoftwareVersion": "17",
        "title": "Synthetic software lifecycle bulletin",
        "milestones": {"endOfSupport": (_MILESTONE_BASE + timedelta(days=60)).isoformat() + "T00:00:00Z"},
    }
]

PROCEDURES = [
    {
        "id": "procedure-001",
        "procedureId": "logical-procedure-001",
        "title": "Synthetic security procedure",
        "severity": "HIGH",
        "detail": [
            {
                "_type": "system.securityAdvisoryProcedureDetails",
                "securityAdvisory": "/api/product/v1/securityAdvisories/advisory-001",
                "fieldNotice": "/api/product/v1/fieldNotices/field-notice-001",
            }
        ],
    }
]

ADVISORIES = [
    {
        "id": "advisory-001",
        "advisoryId": "ADV-SMOKE-001",
        "headline": "Synthetic security advisory",
        "severity": "HIGH",
        "status": "published",
        "summary": "Synthetic advisory for dashboard validation.",
        "firstPublishedAt": "2026-12-01T00:00:00Z",
        "lastRevisedAt": "2026-12-10T00:00:00Z",
        "bulletinUrl": "https://example.invalid/advisory-001",
    }
]

FIELD_NOTICES = [
    {
        "id": "field-notice-001",
        "fieldNoticeId": "FN-SMOKE-001",
        "headline": "Synthetic field notice",
        "impactRating": "HIGH",
        "domain": "network",
        "problemDescription": "Synthetic field notice for dashboard validation.",
        "firstPublishedAt": "2026-12-02T00:00:00Z",
        "lastRevisedAt": "2026-12-11T00:00:00Z",
        "bulletinUrl": "https://example.invalid/field-notice-001",
    }
]


FEEDS = {
    "/api/asset/v1/coverages": COVERAGES,
    "/api/assessment/v1/findings": FINDINGS,
    "/api/product/v1/hardwareEndOfLifeBulletins": HARDWARE_LIFECYCLE,
    "/api/product/v1/softwareEndOfLifeBulletins": SOFTWARE_LIFECYCLE,
    "/api/system/v1/procedureDefs": PROCEDURES,
    "/api/product/v1/securityAdvisories": ADVISORIES,
    "/api/product/v1/fieldNotices": FIELD_NOTICES,
}


def expected_counts() -> Dict[str, int]:
    """Return counts for callers that want to assert the fixture contract."""
    return {ASSET_PATH: len(ASSETS), **{path: len(items) for path, items in FEEDS.items()}}


class MockCiscoIQHandler(BaseHTTPRequestHandler):
    server_version = "CiscoIQMock/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Request paths are useful in test logs, while Authorization is never logged.
        print(f"mock-cisco-iq {self.command} {self.path} {format % args}", flush=True)

    def _json(self, status: HTTPStatus, payload: Any, headers: Optional[Dict[str, str]] = None) -> None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            self._json(HTTPStatus.OK, {"status": "ok", "expected_counts": expected_counts()})
            return
        if self.headers.get("Authorization") != f"Bearer {EXPECTED_TOKEN}":
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "mock token required"})
            return
        if self.headers.get("X-IQ-Region") != REGION:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "X-IQ-Region must be US"})
            return
        if parsed.path == ASSET_PATH:
            query = parse_qs(parsed.query)
            if query.get("after") == ["page-2"]:
                self._json(HTTPStatus.OK, {"items": [ASSETS[1]]})
            elif query.get("after"):
                self._json(HTTPStatus.BAD_REQUEST, {"error": "unknown mock cursor"})
            else:
                self._json(
                    HTTPStatus.OK,
                    {"items": [ASSETS[0]]},
                    {"Link": '<https://us-west-2.iq.cisco.com/api/asset/v1/physicalAssets?after=page-2>; rel="next"'},
                )
            return
        if parsed.path in FEEDS:
            self._json(HTTPStatus.OK, {"items": FEEDS[parsed.path]})
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "unknown mock Cisco IQ path"})

    def do_POST(self) -> None:  # noqa: N802
        self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "mock API is read-only"})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--certfile", type=Path, required=True)
    parser.add_argument("--keyfile", type=Path, required=True)
    parser.add_argument("--pid-file", type=Path)
    args = parser.parse_args()
    if not EXPECTED_TOKEN:
        parser.error("CISCO_IQ_MOCK_TOKEN is required")
    if args.pid_file:
        args.pid_file.write_text(str(os.getpid()), encoding="ascii")
    server = ThreadingHTTPServer((args.host, args.port), MockCiscoIQHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=args.certfile, keyfile=args.keyfile)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print(json.dumps({"status": "ready", "host": args.host, "port": args.port, "expected_counts": expected_counts()}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if args.pid_file:
            args.pid_file.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
