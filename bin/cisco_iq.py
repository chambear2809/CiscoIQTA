#!/usr/bin/env python3
"""Cisco IQ read-only modular input for Splunk.

The input deliberately uses only Python's standard library so it can run on a
Splunk universal forwarder without a third-party package.  API credentials are
read from Splunk's encrypted storage/passwords endpoint using the modular
input session key and are never included in events or logs.
"""
from __future__ import annotations

import argparse
import email.utils
import hashlib
import json
import logging
import math
import os
import pathlib
import re
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

LOG = logging.getLogger("cisco_iq")


class _RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect rejected", headers, None)


def _verified_tls_context() -> ssl.SSLContext:
    """Build a verified client context even when PYTHONHTTPSVERIFY disables defaults."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    paths = ssl.get_default_verify_paths()
    candidates = [os.environ.get("SSL_CERT_FILE"), paths.cafile, "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-certificates.crt"]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            context.load_verify_locations(cafile=candidate)
            return context
    context.load_default_certs()
    return context


NO_REDIRECT_OPENER = urllib.request.build_opener(_RejectRedirect(), urllib.request.HTTPSHandler(context=_verified_tls_context()))
REGIONS = {"US": "us-west-2.iq.cisco.com", "EMEA": "eu-central-1.iq.cisco.com", "APJC": "ap-southeast-2.iq.cisco.com"}
DEFAULT_MAX_SPOOL_BYTES = 512 * 1024 * 1024
MAX_SPOOL_BYTES = 2 * 1024 * 1024 * 1024
MAX_INTERVAL_SECONDS = 30 * 24 * 60 * 60
ENDPOINTS = {
    "assets": ("cisco:ig:asset", "/api/asset/v1/physicalAssets"),
    "coverages": ("cisco:ig:coverage", "/api/asset/v1/coverages"),
    "findings": ("cisco:ig:finding", "/api/assessment/v1/findings"),
    "hardware_lifecycle": ("cisco:ig:lifecycle", "/api/product/v1/hardwareEndOfLifeBulletins"),
    "software_lifecycle": ("cisco:ig:lifecycle", "/api/product/v1/softwareEndOfLifeBulletins"),
    "procedures": ("cisco:ig:procedure", "/api/system/v1/procedureDefs"),
    "security_advisories": ("cisco:ig:advisory", "/api/product/v1/securityAdvisories"),
    "field_notices": ("cisco:ig:field_notice", "/api/product/v1/fieldNotices"),
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _xml_text(root: ET.Element, name: str) -> Optional[str]:
    for elem in root.iter():
        if elem.tag.rsplit("}", 1)[-1] == name or (elem.tag.rsplit("}", 1)[-1] == "key" and elem.attrib.get("name") == name):
            return elem.text
    return None


def _entity_id(value: Any) -> Any:
    """Normalize Cisco IQ entity refs to the opaque terminal ID for joins."""
    if isinstance(value, dict):
        value = value.get("id") or value.get("href") or value.get("url")
    if isinstance(value, str) and "/" in value:
        parsed = urllib.parse.urlparse(value)
        path = parsed.path.rstrip("/")
        if path:
            return urllib.parse.unquote(path.rsplit("/", 1)[-1])
    return value


def _location_label(value: Any) -> Any:
    if not isinstance(value, dict):
        return value
    for key in ("name", "label", "siteName", "city", "id", "href"):
        if value.get(key):
            return _entity_id(value[key])
    address = value.get("address")
    if isinstance(address, str) and address.strip():
        return address.strip()
    if isinstance(address, dict):
        parts = [address.get(key) for key in ("street", "city", "stateOrProvince", "postalCode", "country") if address.get(key)]
        if parts:
            return ", ".join(str(part) for part in parts)
    return None


class SplunkCredentialProvider:
    """Fetch a clear secret from Splunk encrypted credential storage."""

    def __init__(self, session_key: str, credential_name: str, host: str = "https://127.0.0.1:8089", ca_file: Optional[str] = None):
        self.session_key, self.credential_name, self.host = session_key, credential_name, host.rstrip("/")
        splunk_home = os.environ.get("SPLUNK_HOME", "")
        default_ca = os.path.join(splunk_home, "etc", "auth", "cacert.pem") if splunk_home else ""
        self.ca_file = os.path.expandvars(os.path.expanduser(ca_file)) if ca_file else (default_ca if os.path.isfile(default_ca) else None)

    def get(self) -> str:
        try:
            origin = urllib.parse.urlsplit(self.host)
            valid_origin = (
                origin.scheme == "https" and origin.hostname and origin.username is None
                and origin.password is None and origin.path in ("", "/")
                and not origin.query and not origin.fragment
                and (origin.port is None or origin.port > 0)
            )
        except ValueError:
            valid_origin = False
        if not valid_origin:
            raise RuntimeError("Splunk credential storage URL must be an HTTPS origin")
        name = self.credential_name.strip(":")
        path = "/servicesNS/nobody/CiscoIQTA/storage/passwords/" + urllib.parse.quote(":" + name + ":", safe="")
        req = urllib.request.Request(self.host + path, headers={"Authorization": "Splunk " + self.session_key, "Accept": "application/xml"})
        try:
            context = _verified_tls_context()
            if self.ca_file:
                context.load_verify_locations(cafile=self.ca_file)
            # The standard modular-input server_uri is a loopback address and
            # Splunk's built-in certificate is not issued to 127.0.0.1. Keep
            # certificate-chain verification enabled while skipping only the
            # local hostname check. Remote/custom server URIs keep full checks.
            if origin.hostname in ("127.0.0.1", "::1", "localhost"):
                context.check_hostname = False
            opener = urllib.request.build_opener(_RejectRedirect(), urllib.request.HTTPSHandler(context=context))
            with opener.open(req, timeout=10) as response:
                secret = _xml_text(ET.fromstring(response.read()), "clear_password")
        except Exception as exc:
            raise RuntimeError("unable to retrieve Cisco IQ credential from Splunk storage") from exc
        if not secret:
            raise RuntimeError("Cisco IQ credential is missing or inaccessible")
        return secret


class CollectionFailure(RuntimeError):
    """A failed endpoint snapshot with the successfully fetched page counts."""

    def __init__(self, cause: Exception, pages: int, records: int):
        super().__init__(str(cause))
        self.cause, self.pages, self.records = cause, pages, records


class CiscoIQClient:
    def __init__(self, region: str, token: str, timeout: float = 30.0, max_pages: int = 1000, page_size: int = 100, retries: int = 3):
        self.region = region.upper()
        if self.region not in REGIONS:
            raise ValueError("region must be US, EMEA, or APJC")
        if page_size < 1 or page_size > 50000 or max_pages < 1 or max_pages > 1000 or retries < 0 or retries > 5 or not math.isfinite(timeout) or timeout < 1 or timeout > 120:
            raise ValueError("page_size, max_pages, and retries are outside safe bounds")
        self.token, self.timeout, self.max_pages, self.page_size, self.retries = token, timeout, max_pages, page_size, retries
        self.host = REGIONS[self.region]

    def _request(self, path: str, query: Dict[str, str]) -> Tuple[Dict[str, Any], Dict[str, str]]:
        url = "https://" + self.host + path + "?" + urllib.parse.urlencode(query)
        headers = {"Authorization": "Bearer " + self.token, "X-IQ-Region": self.region, "Accept": "application/json"}
        for attempt in range(self.retries + 1):
            try:
                req = urllib.request.Request(url, headers=headers, method="GET")
                with NO_REDIRECT_OPENER.open(req, timeout=self.timeout) as response:
                    body = json.loads(response.read().decode("utf-8"))
                    return body if isinstance(body, dict) else {"items": body}, {k.lower(): v for k, v in response.headers.items()}
            except urllib.error.HTTPError as exc:
                if exc.code not in (408, 425, 429, 500, 502, 503, 504) or attempt >= self.retries:
                    raise
                retry_after = exc.headers.get("Retry-After")
                delay = 2 ** attempt
                if retry_after:
                    try:
                        delay = float(retry_after)
                    except ValueError:
                        try:
                            retry_date = email.utils.parsedate_to_datetime(retry_after)
                            delay = max(0.0, retry_date.timestamp() - time.time())
                        except (TypeError, ValueError, OverflowError):
                            pass
                if delay > 60.0:
                    raise
                delay = min(60.0, delay)
                time.sleep(delay)
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
                if attempt >= self.retries:
                    raise
                time.sleep(min(60.0, 2 ** attempt))
        raise RuntimeError("unreachable")

    @staticmethod
    def _items(body: Dict[str, Any]) -> List[Dict[str, Any]]:
        key = next((k for k in ("items", "data", "results") if k in body), None)
        if key is None or not isinstance(body[key], list):
            raise RuntimeError("malformed list response")
        if any(not isinstance(item, dict) or not item.get("id") for item in body[key]):
            raise RuntimeError("malformed list item")
        return body[key]

    @staticmethod
    def _next(body: Dict[str, Any], headers: Dict[str, str]) -> Optional[str]:
        link = headers.get("link", "")
        for match in re.finditer(r"<([^>]+)>([^<]*)", link):
            relation = re.search(r"(?:^|;)\s*rel\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^;,\s]+))", match.group(2), re.I)
            if not relation or "next" not in re.split(r"\s+", next((x for x in relation.groups() if x is not None), "").strip().lower()):
                continue
            query = urllib.parse.parse_qs(urllib.parse.urlparse(match.group(1)).query)
            if query.get("after"):
                return query["after"][0]
            raise RuntimeError("pagination link missing after cursor")
        if re.search(r"(?:^|;)\s*rel\s*=\s*(?:\"[^\"]*next[^\"]*\"|'[^']*next[^']*'|next)(?:\s*(?:;|,|$))", link, re.I):
            raise RuntimeError("malformed pagination link")
        for key in ("next", "nextCursor", "next_cursor", "after"):
            value = body.get(key)
            if isinstance(value, dict):
                value = value.get("cursor") or value.get("after")
            if value:
                return str(value)
        return None

    def _collect(self, path: str, spool: Optional[Any] = None, transform: Optional[Any] = None, max_spool_bytes: int = DEFAULT_MAX_SPOOL_BYTES) -> Tuple[List[Dict[str, Any]], int, int]:
        rows: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        seen = set()
        page_fingerprints = set()
        records = 0
        spool_bytes = 0
        pages = 0
        try:
            for page in range(1, self.max_pages + 1):
                if cursor and cursor in seen:
                    raise RuntimeError("pagination loop detected")
                if cursor:
                    seen.add(cursor)
                body, headers = self._request(path, {"max": str(self.page_size), "orderby": "id", **({"after": cursor} if cursor else {})})
                pages = page
                page_items = self._items(body)
                fingerprint = hashlib.sha256(json.dumps([item["id"] for item in page_items], separators=(",", ":")).encode()).hexdigest()
                if fingerprint in page_fingerprints:
                    raise RuntimeError("duplicate page detected")
                page_fingerprints.add(fingerprint)
                for item in page_items:
                    if spool is None:
                        rows.append(item)
                    else:
                        value = transform(item) if transform else item
                        line = json.dumps(value, separators=(",", ":"), ensure_ascii=False) + "\n"
                        spool_bytes += len(line.encode("utf-8"))
                        if spool_bytes > max_spool_bytes:
                            raise RuntimeError("snapshot exceeded max_spool_bytes")
                        spool.write(line)
                    records += 1
                cursor = self._next(body, headers)
                if not cursor:
                    return rows, pages, records
            raise RuntimeError("pagination exceeded max_pages; snapshot is incomplete")
        except CollectionFailure:
            raise
        except Exception as exc:
            raise CollectionFailure(exc, pages, records) from exc

    def collect(self, path: str) -> Tuple[List[Dict[str, Any]], int]:
        try:
            rows, pages, _ = self._collect(path)
            return rows, pages
        except CollectionFailure as exc:
            raise exc.cause from exc

    def stage(self, path: str, spool: Any, transform: Optional[Any] = None, max_spool_bytes: int = DEFAULT_MAX_SPOOL_BYTES) -> Tuple[int, int]:
        _, pages, records = self._collect(path, spool, transform, max_spool_bytes)
        return pages, records


def event_payload(record: Dict[str, Any], sourcetype: str, account: str, region: str, endpoint: str, snapshot_id: str, collected_at: Optional[str] = None) -> Dict[str, Any]:
    """Add stable fields while retaining the exact API object under cisco_iq."""
    ref = next((record.get(key) for key in ("asset", "assetRef", "assetReference", "associatedAsset", "physicalAsset", "physicalAssetRef", "assetId", "physicalAssetId") if record.get(key)), None)
    ref_id = _entity_id(ref)
    telemetry_location = record.get("telemetryLocation")
    procedure_ref = record.get("procedure")
    procedure_detail = {}
    if sourcetype == "cisco:ig:procedure" and isinstance(record.get("detail"), list) and record["detail"] and isinstance(record["detail"][0], dict):
        procedure_detail = record["detail"][0]
    coverage_values = record.get("coverages") or record.get("coverage")
    coverage_href = coverage_values.get("href") if isinstance(coverage_values, dict) else None
    coverage_items = coverage_values.get("items") if isinstance(coverage_values, dict) else None
    if not isinstance(coverage_items, list): coverage_items = []
    normalized = {
        "asset_id": record.get("id") if sourcetype == "cisco:ig:asset" else ref_id,
        "finding_id": record.get("id") if sourcetype == "cisco:ig:finding" else None,
        "coverage_id": record.get("id") if sourcetype == "cisco:ig:coverage" else None,
        "coverage_status": record.get("status") if sourcetype == "cisco:ig:coverage" else None,
        "serial": record.get("serial"), "model": record.get("model"), "hostname": record.get("hostname"),
        "management_ip": record.get("managementIp"), "software_version": record.get("softwareVersion"),
        "status": record.get("status"), "criticality": record.get("criticality"),
        "location": _location_label(telemetry_location) or _location_label(record.get("location")),
        "last_telemetry_at": record.get("lastTelemetryAt"), "product": record.get("product"), "coverages": record.get("coverages"),
        "coverage_href": coverage_href,
        "asset_ref": ref,
        "result": record.get("result"), "severity": record.get("severity") or record.get("procedureSeverity"),
        "identified_time": record.get("identifiedAt"), "title": record.get("headline") or record.get("title") or record.get("procedureTitle"),
        "description": record.get("description") or record.get("summary") or record.get("problemDescription") or record.get("details"),
        "summary": record.get("summary") if sourcetype == "cisco:ig:advisory" else None,
        "evidence_logs": record.get("evidenceLogs"),
        "detail": record.get("detail"), "recommendations": record.get("recommendations"),
        "bulletin_id": record.get("id") if sourcetype == "cisco:ig:lifecycle" else None,
        "bulletin_number": record.get("bulletinNumber") if sourcetype == "cisco:ig:lifecycle" else None,
        "product_id": record.get("productId") if sourcetype == "cisco:ig:lifecycle" else None,
        "software_type": record.get("softwareType") if sourcetype == "cisco:ig:lifecycle" else None,
        "major_software_version": record.get("majorSoftwareVersion") if sourcetype == "cisco:ig:lifecycle" else None,
        "maintenance_version": record.get("maintenanceVersion") if sourcetype == "cisco:ig:lifecycle" else None,
        "release_train": record.get("releaseTrain") if sourcetype == "cisco:ig:lifecycle" else None,
        "procedure_id": record.get("id") if sourcetype == "cisco:ig:procedure" else _entity_id(procedure_ref) if sourcetype == "cisco:ig:finding" else None,
        "procedure_entity_ref": procedure_ref if sourcetype == "cisco:ig:finding" else None,
        "logical_procedure_id": record.get("procedureId") if sourcetype == "cisco:ig:procedure" else None,
        "procedure_title": record.get("title") if sourcetype == "cisco:ig:procedure" else None,
        "procedure_severity": record.get("severity") if sourcetype == "cisco:ig:procedure" else None,
        "security_advisory_id": _entity_id(procedure_detail.get("securityAdvisory")) if sourcetype == "cisco:ig:procedure" else None,
        "field_notice_ref_id": _entity_id(procedure_detail.get("fieldNotice")) if sourcetype == "cisco:ig:procedure" else None,
        "advisory_entity_id": record.get("id") if sourcetype == "cisco:ig:advisory" else None,
        "advisory_number": record.get("advisoryId") if sourcetype == "cisco:ig:advisory" else None,
        "advisory_status": record.get("status") if sourcetype == "cisco:ig:advisory" else None,
        "first_published_at": record.get("firstPublishedAt") if sourcetype in ("cisco:ig:advisory", "cisco:ig:field_notice") else None,
        "last_revised_at": record.get("lastRevisedAt") if sourcetype in ("cisco:ig:advisory", "cisco:ig:field_notice") else None,
        "bulletin_url": record.get("bulletinUrl") if sourcetype in ("cisco:ig:advisory", "cisco:ig:field_notice") else None,
        "field_notice_entity_id": record.get("id") if sourcetype == "cisco:ig:field_notice" else None,
        "field_notice_number": record.get("fieldNoticeId") if sourcetype == "cisco:ig:field_notice" else None,
        "field_notice_impact_rating": record.get("impactRating") if sourcetype == "cisco:ig:field_notice" else None,
        "field_notice_domain": record.get("domain") if sourcetype == "cisco:ig:field_notice" else None,
    }
    criticality = record.get("criticality")
    if isinstance(criticality, dict):
        normalized["criticality_importance"] = criticality.get("importance")
        normalized["criticality_role"] = criticality.get("role")
    if coverage_items:
        normalized["coverage_refs"] = [_entity_id(x) for x in coverage_items if _entity_id(x)]
    normalized = {k: v for k, v in normalized.items() if v is not None}
    if sourcetype == "cisco:ig:lifecycle" and isinstance(record.get("milestones"), dict):
        today = datetime.now(timezone.utc).date()
        upcoming = []
        for key, value in record["milestones"].items():
            if isinstance(value, str):
                try:
                    date = datetime.fromisoformat(value.replace("Z", "+00:00")).date()
                    if date >= today: upcoming.append((date, key, value))
                except ValueError: pass
        if upcoming:
            date, key, _value = min(upcoming)
            normalized["next_milestone_date"], normalized["next_milestone_name"] = date.isoformat(), key
    return {"account": account, "region": region, "collected_at": collected_at or utc_now(), "snapshot_id": snapshot_id, "source_endpoint": endpoint, "collection_complete": True, **normalized, "cisco_iq": record}


def collection_event(account: str, region: str, endpoint: str, snapshot_id: str, status: str, complete: bool, pages: int = 0, records: int = 0, error: Optional[str] = None, interval_seconds: int = 3600, http_status: Optional[int] = None) -> Dict[str, Any]:
    result: Dict[str, Any] = {"account": account, "region": region, "collected_at": utc_now(), "snapshot_id": snapshot_id, "source_endpoint": endpoint, "status": status, "collection_complete": complete, "pages": pages, "records": records, "interval_seconds": interval_seconds}
    if error:
        result["error"] = error
    if http_status is not None:
        result["http_status"] = http_status
    return result


def failure(exc: Exception) -> Tuple[str, str, Optional[int]]:
    source = exc.cause if isinstance(exc, CollectionFailure) else exc
    code = getattr(source, "code", None)
    if isinstance(code, int) and code == 429: return "rate_limited", "rate_limited", code
    if isinstance(code, int) and code in (401, 403): return "authorization_error", "authorization_failed", code
    if isinstance(code, int) and code == 404: return "unavailable", "endpoint_unavailable", code
    if isinstance(source, RuntimeError) and any(x in str(source) for x in ("pagination", "malformed", "duplicate page")):
        return "incomplete", "incomplete_snapshot", None
    if isinstance(source, RuntimeError) and "credential" in str(source): return "credential_error", "credential_unavailable", None
    if isinstance(source, RuntimeError) and "max_spool_bytes" in str(source): return "incomplete", "snapshot_size_limit_exceeded", None
    return "error", type(source).__name__, code if isinstance(code, int) else None


def emit(events: Iterable[Tuple[str, Dict[str, Any], str]]) -> None:
    sys.stdout.write("<stream>")
    for sourcetype, payload, source in events:
        event = ET.Element("event")
        ET.SubElement(event, "data").text = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        ET.SubElement(event, "sourcetype").text = sourcetype
        ET.SubElement(event, "source").text = source
        sys.stdout.write(ET.tostring(event, encoding="unicode"))
    sys.stdout.write("</stream>\n")
    sys.stdout.flush()


def run(config: Dict[str, str], session_key: str) -> None:
    run_id = uuid.uuid4().hex
    account, region = config.get("account", "default"), config.get("region", "US").upper()
    try:
        interval_seconds = int(config.get("interval", config.get("interval_seconds", 3600)))
    except (TypeError, ValueError):
        interval_seconds = 3600
    selected = [x.strip() for x in config.get("endpoints", "assets,coverages,findings,hardware_lifecycle,software_lifecycle").split(",") if x.strip()]
    checkpoints: List[Tuple[pathlib.Path, Dict[str, Any]]] = []
    if not selected or any(name not in ENDPOINTS for name in selected):
        emit([("cisco:ig:collection", collection_event(account, region, "configuration", snapshot_id_for(account, region, "configuration", run_id), "error", False, error="invalid_endpoint_configuration", interval_seconds=interval_seconds), "cisco_iq://" + account)])
        return
    try:
        validate_config({**config, "account": account, "region": region, "endpoints": ",".join(selected)})
        interval_seconds = int(config.get("interval", config.get("interval_seconds", 3600)))
    except (TypeError, ValueError) as exc:
        reason = "invalid_input_configuration"
        detail = str(exc).strip()
        if detail:
            reason = reason + ": " + detail
        emit([("cisco:ig:collection", collection_event(account, region, "configuration", snapshot_id_for(account, region, "configuration", run_id), "error", False, error=reason, interval_seconds=max(60, interval_seconds)), "cisco_iq://" + account)])
        return

    def endpoint_events() -> Iterable[Tuple[str, Dict[str, Any], str]]:
        try:
            token = SplunkCredentialProvider(
                session_key,
                config.get("credential_name", "cisco_iq_api_key"),
                config.get("server_uri", "https://127.0.0.1:8089"),
                config.get("splunk_ca_file") or None,
            ).get()
            client = CiscoIQClient(region, token, float(config.get("timeout", 30)), int(config.get("max_pages", 1000)), int(config.get("page_size", 100)), int(config.get("retries", 3)))
        except Exception as exc:
            category, reason, http_status = failure(exc)
            for name in selected:
                path = ENDPOINTS[name][1]
                sid = snapshot_id_for(account, region, path, run_id)
                yield ("cisco:ig:collection", collection_event(account, region, path, sid, category, False, error=reason, interval_seconds=interval_seconds, http_status=http_status), "cisco_iq://" + account)
            return

        checkpoint_dir = os.path.expanduser(os.path.expandvars(config.get("checkpoint_dir", "")))
        for name in selected:
            sourcetype, path = ENDPOINTS[name]
            snapshot_id = snapshot_id_for(account, region, path, run_id)
            collected_at = utc_now()
            pages = records = 0
            try:
                # Stage normalized records into one capped spool. The spool
                # remains atomic per endpoint and rolls to disk after 1 MiB.
                with tempfile.SpooledTemporaryFile(max_size=1024 * 1024, mode="w+t", encoding="utf-8") as event_spool:
                    transform = lambda row: event_payload(row, sourcetype, account, region, path, snapshot_id, collected_at)
                    pages, records = client.stage(path, event_spool, transform, int(config.get("max_spool_bytes", DEFAULT_MAX_SPOOL_BYTES)))
                    event_spool.flush()
                    event_spool.seek(0)
                    for line in event_spool:
                        yield sourcetype, json.loads(line), "cisco_iq://" + account
                yield ("cisco:ig:collection", collection_event(account, region, path, snapshot_id, "success", True, pages, records, interval_seconds=interval_seconds), "cisco_iq://" + account)
                if checkpoint_dir:
                    checkpoint = pathlib.Path(checkpoint_dir) / (hashlib.sha256((account + region + path).encode()).hexdigest()[:24] + ".json")
                    checkpoints.append((checkpoint, {"snapshot_id": snapshot_id, "completed_at": collected_at, "pages": pages, "records": records}))
            except Exception as exc:
                cause = exc.cause if isinstance(exc, CollectionFailure) else exc
                if isinstance(exc, CollectionFailure):
                    pages, records = exc.pages, exc.records
                LOG.error("Cisco IQ collection failed for %s: %s", path, type(cause).__name__)
                category, reason, http_status = failure(exc)
                yield ("cisco:ig:collection", collection_event(account, region, path, snapshot_id, category, False, pages, records, reason, interval_seconds, http_status), "cisco_iq://" + account)

    emit(endpoint_events())
    # Only persist after the complete event stream was emitted. Replay is
    # intentionally at-least-once; each invocation gets a new snapshot ID.
    # Consumers select the latest successful snapshot and deduplicate records
    # within that snapshot by entity ID.
    for checkpoint, state in checkpoints:
        try:
            checkpoint.parent.mkdir(parents=True, exist_ok=True)
            temporary = checkpoint.with_suffix(checkpoint.suffix + ".tmp")
            temporary.write_text(json.dumps(state), encoding="utf-8")
            os.replace(temporary, checkpoint)
        except OSError as exc:
            LOG.error("checkpoint persistence failed: %s", type(exc).__name__)


def snapshot_id_for(account: str, region: str, endpoint: str, run_id: str) -> str:
    """Unique identity per run; replay consumers should deduplicate event IDs."""
    return hashlib.sha256((account + "|" + region + "|" + endpoint + "|" + run_id).encode()).hexdigest()[:20]


def scheme() -> None:
    root = ET.Element("scheme")
    ET.SubElement(root, "title").text = "Cisco IQ"
    ET.SubElement(root, "description").text = "Read-only Cisco IQ inventory and assessment collection"
    ET.SubElement(root, "use_external_validation").text = "true"
    ET.SubElement(root, "streaming_mode").text = "xml"
    args = ET.SubElement(root, "endpoint", {"name": "cisco_iq"})
    arguments = ET.SubElement(args, "args")
    definitions = (
        ("account", "Account label", "Label used to distinguish this Cisco IQ tenant in events and dashboards.", "string", True),
        ("region", "Cisco IQ region", "One of US, EMEA, or APJC.", "string", True),
        ("credential_name", "Splunk credential name", "Username of the app-scoped encrypted Splunk credential containing the Cisco IQ API token.", "string", True),
        ("endpoints", "API feeds", "Comma-separated endpoint keys: assets, coverages, findings, hardware_lifecycle, software_lifecycle, procedures, security_advisories, field_notices.", "string", True),
        ("page_size", "Page size", "Records requested per API page (1-50000).", "number", False),
        ("max_pages", "Maximum pages", "Maximum pages per endpoint snapshot (1-1000).", "number", False),
        ("timeout", "HTTP timeout", "Per-request timeout in seconds (1-120).", "number", False),
        ("retries", "Retries", "Retries for transient HTTP and transport failures (0-5).", "number", False),
        ("max_spool_bytes", "Maximum snapshot spool size", "Maximum staged event bytes for one endpoint snapshot (1 MiB to 2 GiB; default 512 MiB).", "number", False),
        ("splunk_ca_file", "Splunk management CA file", "Optional PEM CA bundle for the Splunk management API; defaults to SPLUNK_HOME/etc/auth/cacert.pem when present.", "string", False),
    )
    for name, title, description, data_type, required in definitions:
        argument = ET.SubElement(arguments, "arg", {"name": name})
        ET.SubElement(argument, "title").text = title
        ET.SubElement(argument, "description").text = description
        ET.SubElement(argument, "data_type").text = data_type
        ET.SubElement(argument, "required_on_create").text = "true" if required else "false"
        ET.SubElement(argument, "required_on_edit").text = "true" if required else "false"
    sys.stdout.write(ET.tostring(root, encoding="unicode"))


def read_input_xml(root: ET.Element) -> Tuple[Dict[str, str], str, str, Optional[str], str]:
    """Read both run-mode and external-validation modular-input XML shapes."""
    session_key = root.findtext("session_key") or ""
    server_uri = root.findtext("server_uri") or "https://127.0.0.1:8089"
    checkpoint_dir = root.findtext("checkpoint_dir")
    stanza = root.find("configuration/stanza")
    if stanza is None:
        stanza = root.find("item")
    config: Dict[str, str] = {}
    stanza_name = "default"
    if stanza is not None:
        stanza_name = stanza.attrib.get("name", "default")
        for child in stanza:
            key = child.attrib.get("name", child.tag)
            if child.tag == "param_list":
                config[key] = ",".join(value.text or "" for value in child.findall("value"))
            else:
                config[key] = child.text or ""
    defaults = {
        "account": stanza_name.split("://", 1)[-1],
        "region": "US",
        "credential_name": "cisco_iq_api_key",
        "endpoints": "assets,coverages,findings,hardware_lifecycle,software_lifecycle",
        "page_size": "500",
        "max_pages": "1000",
        "timeout": "30",
        "retries": "3",
        "max_spool_bytes": str(DEFAULT_MAX_SPOOL_BYTES),
    }
    for key, value in defaults.items():
        if not config.get(key):
            config[key] = value
    config.setdefault("server_uri", server_uri)
    if checkpoint_dir:
        config.setdefault("checkpoint_dir", checkpoint_dir)
    return config, session_key, server_uri, checkpoint_dir, stanza_name


def validate_config(config: Dict[str, str]) -> None:
    region = config.get("region", "US").upper()
    if region not in REGIONS:
        raise ValueError("region must be US, EMEA, or APJC")
    if not config.get("account", "").strip():
        raise ValueError("account must not be empty")
    if not config.get("credential_name", "cisco_iq_api_key").strip().strip(":"):
        raise ValueError("credential_name must not be empty")
    selected = [value.strip() for value in config.get("endpoints", "").split(",") if value.strip()]
    if not selected or any(value not in ENDPOINTS for value in selected) or len(set(selected)) != len(selected):
        raise ValueError("endpoints must be a non-empty comma-separated list of supported endpoint keys")
    try:
        page_size = int(config.get("page_size", "500"))
        max_pages = int(config.get("max_pages", "1000"))
        retries = int(config.get("retries", "3"))
        timeout = float(config.get("timeout", "30"))
        interval = int(config.get("interval", config.get("interval_seconds", "3600")))
        max_spool_bytes = int(config.get("max_spool_bytes", str(DEFAULT_MAX_SPOOL_BYTES)))
    except (TypeError, ValueError) as exc:
        raise ValueError("page_size, max_pages, retries, timeout, and interval must be numeric") from exc
    if page_size < 1 or page_size > 50000:
        raise ValueError("page_size must be between 1 and 50000")
    if max_pages < 1 or max_pages > 1000:
        raise ValueError("max_pages must be between 1 and 1000")
    if retries < 0 or retries > 5:
        raise ValueError("retries must be between 0 and 5")
    if not math.isfinite(timeout) or timeout < 1 or timeout > 120:
        raise ValueError("timeout must be between 1 and 120 seconds")
    if interval < 60 or interval > MAX_INTERVAL_SECONDS:
        raise ValueError("interval must be between 60 seconds and 30 days")
    if max_spool_bytes < 1024 * 1024 or max_spool_bytes > MAX_SPOOL_BYTES:
        raise ValueError("max_spool_bytes must be between 1048576 and 2147483648")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scheme", action="store_true")
    parser.add_argument("--validate-arguments", action="store_true")
    parser.add_argument("--config", action="store_true")
    args = parser.parse_args()
    if args.scheme:
        scheme(); return
    if args.validate_arguments:
        try:
            root = ET.fromstring(sys.stdin.read())
            config, _, _, _, _ = read_input_xml(root)
            validate_config(config)
            return
        except Exception as exc:
            error = ET.Element("error")
            ET.SubElement(error, "message").text = str(exc)
            sys.stdout.write(ET.tostring(error, encoding="unicode"))
            sys.stdout.flush()
            raise SystemExit(1)
    # Splunk invokes modular inputs in run mode with no arguments and sends
    # the configuration XML over stdin. --config remains accepted for local
    # manual invocation, but is not required by the Splunk protocol.
    raw = sys.stdin.read()
    root = ET.fromstring(raw)
    config, session_key, _, _, _ = read_input_xml(root)
    run(config, session_key)


if __name__ == "__main__":
    logging.basicConfig(stream=sys.stderr, level=logging.INFO)
    main()
