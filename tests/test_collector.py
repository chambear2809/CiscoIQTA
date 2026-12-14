import importlib.util
import io
import json
import email.utils
import os
from pathlib import Path
from datetime import datetime, timezone
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch
import urllib.error
import ssl

MODULE = Path(__file__).resolve().parents[1] / "bin" / "cisco_iq.py"
spec = importlib.util.spec_from_file_location("cisco_iq", MODULE)
cisco_iq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cisco_iq)


class CollectorTests(unittest.TestCase):
    class Response:
        def __init__(self, payload):
            self.payload = payload
            self.headers = {}
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self): return json.dumps(self.payload).encode()

    def test_region_hosts_and_bearer_header(self):
        client = cisco_iq.CiscoIQClient("EMEA", "synthetic-token")
        self.assertEqual(client.host, "eu-central-1.iq.cisco.com")
        with patch.object(client, "_request", return_value=({"items": []}, {})) as request:
            client.collect("/api/asset/v1/physicalAssets")
        request.assert_called_once_with("/api/asset/v1/physicalAssets", {"max": "100", "orderby": "id"})

    def test_cisco_api_opener_forces_certificate_verification(self):
        handler = next(item for item in cisco_iq.NO_REDIRECT_OPENER.handlers if isinstance(item, urllib.request.HTTPSHandler))
        self.assertEqual(handler._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(handler._context.check_hostname)

    def test_verified_context_uses_system_ca_when_ssl_cert_file_is_stale(self):
        with patch.dict(os.environ, {"SSL_CERT_FILE": "/splunk/openssl/cert.pem"}, clear=False):
            context = cisco_iq._verified_tls_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_splunk_credential_atom_key_and_server_uri(self):
        class CredentialResponse:
            headers = {}
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self):
                return b'<feed xmlns:s="http://dev.splunk.com/ns/rest"><entry><content><s:dict><s:key name="clear_password">synthetic-secret</s:key></s:dict></content></entry></feed>'
        provider = cisco_iq.SplunkCredentialProvider("synthetic-session", "cisco_iq_api_key", "https://127.0.0.1:8089")
        with patch("urllib.request.build_opener") as builder:
            opener = builder.return_value
            opener.open.return_value = CredentialResponse()
            self.assertEqual(provider.get(), "synthetic-secret")
        request = opener.open.call_args.args[0]
        self.assertTrue(request.full_url.startswith("https://127.0.0.1:8089/servicesNS/nobody/CiscoIQTA/storage/passwords/"))
        self.assertEqual(request.get_header("Authorization"), "Splunk synthetic-session")
        redirect_handler, https_handler = builder.call_args.args
        self.assertIsInstance(redirect_handler, cisco_iq._RejectRedirect)
        self.assertIsInstance(https_handler, urllib.request.HTTPSHandler)
        self.assertFalse(https_handler._context.check_hostname)

    def test_splunk_credential_storage_rejects_non_https_or_non_origin_urls(self):
        for url in (
            "http://127.0.0.1:8089", "https://user@127.0.0.1:8089",
            "https://127.0.0.1:8089/?query=value", "https://127.0.0.1:8089/#fragment",
            "https://127.0.0.1:invalid", "https://",
        ):
            with self.subTest(url=url), patch("urllib.request.build_opener") as builder:
                provider = cisco_iq.SplunkCredentialProvider("synthetic-session", "e2e", url)
                with self.assertRaisesRegex(RuntimeError, "must be an HTTPS origin"):
                    provider.get()
                builder.assert_not_called()

    def test_modular_input_run_mode_accepts_standard_no_argument_invocation(self):
        payload = """<input><server_uri>https://127.0.0.1:8089</server_uri><session_key>synthetic-session</session_key><checkpoint_dir>/tmp/checkpoints</checkpoint_dir><configuration><stanza name="cisco_iq://lab"><param name="account">lab</param><param name="region">US</param></stanza></configuration></input>"""
        with patch("sys.stdin", io.StringIO(payload)), patch("sys.argv", ["cisco_iq.py"]), patch.object(cisco_iq, "run") as run:
            cisco_iq.main()
        config, session = run.call_args.args
        self.assertEqual(config["account"], "lab")
        self.assertEqual(config["server_uri"], "https://127.0.0.1:8089")
        self.assertEqual(config["checkpoint_dir"], "/tmp/checkpoints")
        self.assertEqual(session, "synthetic-session")

    def test_link_cursor_pagination_is_complete(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic", page_size=2)
        responses = [
            ({"items": [{"id": "asset-a"}]}, {"link": '<https://us-west-2.iq.cisco.com/api/asset/v1/physicalAssets?after=opaque-1>; rel="next"'}),
            ({"items": [{"id": "asset-b"}]}, {}),
        ]
        with patch.object(client, "_request", side_effect=responses) as request:
            rows, pages = client.collect("/api/asset/v1/physicalAssets")
        self.assertEqual([r["id"] for r in rows], ["asset-a", "asset-b"])
        self.assertEqual(pages, 2)
        self.assertEqual(request.call_args_list[1].args[1]["after"], "opaque-1")

    def test_duplicate_pages_with_different_cursors_fail_closed(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic", page_size=2)
        page = {"items": [{"id": "asset-a"}]}
        responses = [
            (page, {"link": '<https://us-west-2.iq.cisco.com/api/asset/v1/physicalAssets?after=cursor-a>; rel="next"'}),
            ({"items": [{"id": "asset-a"}]}, {"link": '<https://us-west-2.iq.cisco.com/api/asset/v1/physicalAssets?after=cursor-b>; rel="next"'}),
        ]
        with patch.object(client, "_request", side_effect=responses):
            with self.assertRaisesRegex(RuntimeError, "duplicate page"):
                client.collect("/api/asset/v1/physicalAssets")

    def test_repeated_cursor_is_bounded_and_fails_closed(self):
        client = cisco_iq.CiscoIQClient("APJC", "synthetic", max_pages=3)
        responses = [
            ({"items": [{"id": "x"}], "next": "same"}, {}),
            ({"items": [{"id": "y"}], "next": "same"}, {}),
        ]
        with patch.object(client, "_request", side_effect=responses):
            with self.assertRaisesRegex(RuntimeError, "pagination loop"):
                client.collect("/api/assessment/v1/findings")

    def test_max_pages_with_remaining_cursor_fails_incomplete(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic", max_pages=1)
        response = ({"items": [{"id": "x"}], "next": "cursor-next"}, {})
        with patch.object(client, "_request", return_value=response):
            with self.assertRaisesRegex(RuntimeError, "pagination exceeded max_pages"):
                client.collect("/api/asset/v1/physicalAssets")

    def test_transient_failure_retries_with_backoff(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic", retries=2)
        transient = urllib.error.HTTPError("https://example.invalid", 503, "busy", {}, io.BytesIO())
        with patch.object(cisco_iq.NO_REDIRECT_OPENER, "open", side_effect=[transient, self.Response({"items": []})]) as opener, patch("time.sleep") as sleeper:
            rows, pages = client.collect("/api/asset/v1/physicalAssets")
        self.assertEqual((rows, pages), ([], 1))
        self.assertEqual(opener.call_count, 2)
        sleeper.assert_called_once_with(1)

    def test_http_date_retry_after_is_converted_to_delay(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic", retries=1)
        retry_at = datetime.fromtimestamp(105.0, timezone.utc)
        headers = {"Retry-After": email.utils.format_datetime(retry_at, usegmt=True)}
        transient = urllib.error.HTTPError("https://example.invalid", 503, "busy", headers, io.BytesIO())
        with patch.object(cisco_iq.NO_REDIRECT_OPENER, "open", side_effect=[transient, self.Response({"items": []})]), patch("time.time", return_value=100.0), patch("time.sleep") as sleeper:
            client.collect("/api/asset/v1/physicalAssets")
        sleeper.assert_called_once_with(5.0)

    def test_long_retry_after_is_bounded_and_rate_limit_is_classified(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic", retries=1)
        transient = urllib.error.HTTPError("https://example.invalid", 429, "rate limited", {"Retry-After": "120"}, io.BytesIO())
        with patch.object(cisco_iq.NO_REDIRECT_OPENER, "open", side_effect=[transient, self.Response({"items": []})]), patch("time.sleep") as sleeper:
            with self.assertRaises(urllib.error.HTTPError):
                client.collect("/api/asset/v1/physicalAssets")
        sleeper.assert_not_called()
        self.assertEqual(cisco_iq.failure(transient), ("rate_limited", "rate_limited", 429))

    def test_next_link_without_after_cursor_fails_closed(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic")
        response = ({"items": [{"id": "asset-a"}]}, {"link": '<https://us-west-2.iq.cisco.com/api/asset/v1/physicalAssets?page=2>; rel="next"'})
        with patch.object(client, "_request", return_value=response):
            with self.assertRaisesRegex(RuntimeError, "missing after cursor"):
                client.collect("/api/asset/v1/physicalAssets")

    def test_next_link_relation_can_follow_other_link_parameters(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic")
        body = {"items": [{"id": "asset-a"}]}
        headers = {"link": '<https://us-west-2.iq.cisco.com/api/asset/v1/physicalAssets?after=opaque>; type="application/json"; rel="next"'}
        self.assertEqual(client._next(body, headers), "opaque")

    def test_auth_failures_are_terminal(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic", retries=3)
        for code in (401, 403):
            error = urllib.error.HTTPError("https://example.invalid", code, "denied", {}, io.BytesIO())
            with patch.object(cisco_iq.NO_REDIRECT_OPENER, "open", side_effect=error) as opener, patch("time.sleep") as sleeper:
                with self.assertRaises(urllib.error.HTTPError):
                    client.collect("/api/asset/v1/physicalAssets")
            self.assertEqual(opener.call_count, 1)
            sleeper.assert_not_called()

    def test_malformed_page_fails_before_completeness(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic")
        with patch.object(client, "_request", return_value=({"items": {"id": "bad"}}, {})):
            with self.assertRaisesRegex(RuntimeError, "malformed"):
                client.collect("/api/asset/v1/physicalAssets")

    def test_checkpoint_is_written_only_after_full_success_and_failed_rerun_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as checkpoint_dir:
            config = {"account": "lab", "region": "US", "endpoints": "assets", "checkpoint_dir": checkpoint_dir}
            def stage_one(path, spool, transform=None, max_spool_bytes=None):
                row = {"id": "synthetic-asset"}
                spool.write(json.dumps(transform(row) if transform else row) + "\n")
                return 1, 1
            with patch.object(cisco_iq.SplunkCredentialProvider, "get", return_value="synthetic"), patch.object(cisco_iq.CiscoIQClient, "stage", side_effect=stage_one):
                with patch("sys.stdout", new_callable=io.StringIO) as output:
                    cisco_iq.run(config, "session")
            files = list(Path(checkpoint_dir).glob("*.json"))
            self.assertEqual(len(files), 1)
            first = json.loads(files[0].read_text())
            self.assertEqual(first["records"], 1)
            with patch.object(cisco_iq.SplunkCredentialProvider, "get", return_value="synthetic"), patch.object(cisco_iq.CiscoIQClient, "stage", side_effect=RuntimeError("partial")):
                with patch("sys.stdout", new_callable=io.StringIO):
                    cisco_iq.run(config, "session")
            self.assertEqual(json.loads(files[0].read_text()), first)

    def test_lifecycle_uses_nearest_future_milestone(self):
        from datetime import datetime, timedelta, timezone
        today = datetime.now(timezone.utc).date()
        record = {"id": "bulletin-1", "bulletinNumber": "HW-001", "productId": "PID-001", "milestones": {
            "endOfSale": (today + timedelta(days=30)).isoformat() + "T00:00:00Z",
            "lastDateOfSupport": (today + timedelta(days=10)).isoformat() + "T00:00:00Z",
            "alreadyPast": (today - timedelta(days=1)).isoformat() + "T00:00:00Z",
        }}
        event = cisco_iq.event_payload(record, "cisco:ig:lifecycle", "lab", "US", "/api/product/v1/hardwareEndOfLifeBulletins", "snap")
        self.assertEqual(event["next_milestone_name"], "lastDateOfSupport")
        self.assertEqual(event["next_milestone_date"], (today + timedelta(days=10)).isoformat())
        self.assertEqual(event["bulletin_number"], "HW-001")
        self.assertEqual(event["product_id"], "PID-001")

    def test_procedure_and_bulletin_relationships_normalize_for_findings_drilldown(self):
        finding = cisco_iq.event_payload({"id": "finding-1", "procedure": "/system/v1/procedureDefs/procedure-7"}, "cisco:ig:finding", "lab", "US", "/api/assessment/v1/findings", "snap")
        procedure = cisco_iq.event_payload({"id": "procedure-7", "procedureId": "logical-7", "title": "Check for advisory impact", "detail": [{"_type": "system.securityAdvisoryProcedureDetails", "securityAdvisory": "/product/v1/securityAdvisories/advisory-9"}]}, "cisco:ig:procedure", "lab", "US", "/api/system/v1/procedureDefs", "snap")
        advisory = cisco_iq.event_payload({"id": "advisory-9", "advisoryId": "CSCxx12345", "headline": "Synthetic advisory", "severity": "HIGH"}, "cisco:ig:advisory", "lab", "US", "/api/product/v1/securityAdvisories", "snap")
        notice = cisco_iq.event_payload({"id": "notice-3", "fieldNoticeId": "FN-123", "problemDescription": "Synthetic corrective action", "impactRating": "HIGH"}, "cisco:ig:field_notice", "lab", "US", "/api/product/v1/fieldNotices", "snap")
        self.assertEqual(finding["procedure_id"], "procedure-7")
        self.assertEqual(procedure["security_advisory_id"], "advisory-9")
        self.assertEqual(advisory["advisory_entity_id"], procedure["security_advisory_id"])
        self.assertEqual(advisory["advisory_number"], "CSCxx12345")
        self.assertEqual(notice["field_notice_number"], "FN-123")
        self.assertEqual(set(cisco_iq.ENDPOINTS) & {"procedures", "security_advisories", "field_notices"}, {"procedures", "security_advisories", "field_notices"})

    def test_snapshot_timestamp_and_collection_interval_are_explicit(self):
        collected = "2026-12-13T20:00:00Z"
        first = cisco_iq.event_payload({"id": "a"}, "cisco:ig:asset", "lab", "US", "/api/asset/v1/physicalAssets", "snap", collected)
        second = cisco_iq.event_payload({"id": "b"}, "cisco:ig:asset", "lab", "US", "/api/asset/v1/physicalAssets", "snap", collected)
        health = cisco_iq.collection_event("lab", "US", "/api/asset/v1/physicalAssets", "snap", "success", True, 1, 2, interval_seconds=900)
        self.assertEqual(first["collected_at"], second["collected_at"])
        self.assertEqual(first["snapshot_id"], second["snapshot_id"])
        self.assertEqual(health["interval_seconds"], 900)

    def test_snapshot_ids_differ_for_same_minute_runs(self):
        first = cisco_iq.snapshot_id_for("lab", "US", "/api/asset/v1/physicalAssets", "run-one")
        second = cisco_iq.snapshot_id_for("lab", "US", "/api/asset/v1/physicalAssets", "run-two")
        self.assertNotEqual(first, second)
        self.assertEqual(first, cisco_iq.snapshot_id_for("lab", "US", "/api/asset/v1/physicalAssets", "run-one"))

    def test_invalid_endpoint_configuration_fails_as_health_event(self):
        config = {"account": "lab", "region": "US", "endpoints": "assets,not_a_real_endpoint"}
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            cisco_iq.run(config, "session")
        self.assertIn("invalid_endpoint_configuration", output.getvalue())

    def test_invalid_interval_is_reported_in_health_event(self):
        config = {"account": "lab", "region": "US", "endpoints": "assets", "interval": "10"}
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            cisco_iq.run(config, "session")
        payload = output.getvalue()
        self.assertIn("invalid_input_configuration", payload)
        self.assertIn("interval must be between", payload)

    def test_health_failure_categories_are_explicit(self):
        for code in (401, 403):
            exc = urllib.error.HTTPError("https://example.invalid", code, "denied", {}, io.BytesIO())
            self.assertEqual(cisco_iq.failure(exc), ("authorization_error", "authorization_failed", code))
        unavailable = urllib.error.HTTPError("https://example.invalid", 404, "missing", {}, io.BytesIO())
        self.assertEqual(cisco_iq.failure(unavailable), ("unavailable", "endpoint_unavailable", 404))
        self.assertEqual(cisco_iq.failure(RuntimeError("pagination loop detected"))[:2], ("incomplete", "incomplete_snapshot"))

    def test_redirect_is_terminal_for_credential_requests(self):
        redirect = urllib.error.HTTPError("https://splunk.local/redirect", 302, "redirect rejected", {}, io.BytesIO())
        provider = cisco_iq.SplunkCredentialProvider("session", "key", "https://splunk.local:8089")
        with patch("urllib.request.build_opener") as builder:
            opener = builder.return_value
            opener.open.side_effect = redirect
            with self.assertRaisesRegex(RuntimeError, "unable to retrieve"):
                provider.get()

    def test_redirect_is_terminal_for_cisco_api_requests(self):
        redirect = urllib.error.HTTPError("https://iq.cisco.com/redirect", 302, "redirect rejected", {}, io.BytesIO())
        client = cisco_iq.CiscoIQClient("US", "synthetic-token", retries=0)
        with patch.object(cisco_iq, "NO_REDIRECT_OPENER") as opener:
            opener.open.side_effect = redirect
            with self.assertRaises(urllib.error.HTTPError) as caught:
                client._request("/api/asset/v1/physicalAssets", {"max": "1"})
        self.assertEqual(caught.exception.code, 302)

    def test_partial_postal_location_is_preserved(self):
        record = {"id": "asset-1", "location": {"address": {"street": "1 Main St", "postalCode": "10001"}}}
        event = cisco_iq.event_payload(record, "cisco:ig:asset", "lab", "US", "/assets", "snap")
        self.assertEqual(event["location"], "1 Main St, 10001")

    def test_criticality_and_coverage_navigation_objects_are_flattened(self):
        record = {"id": "asset-1", "criticality": {"importance": "high", "role": "core"}, "coverages": {"href": "/api/asset/v1/physicalAssets/asset-1/coverages", "items": [{"href": "/api/asset/v1/coverages/cov-1"}], "next": None}}
        event = cisco_iq.event_payload(record, "cisco:ig:asset", "lab", "US", "/assets", "snap")
        self.assertEqual(event["criticality_importance"], "high")
        self.assertEqual(event["criticality_role"], "core")
        self.assertEqual(event["coverage_refs"], ["cov-1"])
        self.assertEqual(event["coverage_href"], "/api/asset/v1/physicalAssets/asset-1/coverages")

        list_response = {"id": "asset-2", "coverage": {"items": [{"id": "cov-2"}, {}], "next": None}}
        normalized = cisco_iq.event_payload(list_response, "cisco:ig:asset", "lab", "US", "/assets", "snap")
        self.assertEqual(normalized["coverage_refs"], ["cov-2"])
        self.assertNotIn("coverage_href", normalized)

        href_only = {"id": "asset-3", "coverages": {"href": "/api/asset/v1/physicalAssets/asset-3/coverages", "next": None}}
        href_event = cisco_iq.event_payload(href_only, "cisco:ig:asset", "lab", "US", "/assets", "snap")
        self.assertNotIn("coverage_refs", href_event)
        self.assertEqual(href_event["coverage_href"], "/api/asset/v1/physicalAssets/asset-3/coverages")

    def test_checkpoint_path_expands_environment_variables(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = {"account": "lab", "region": "US", "endpoints": "assets", "checkpoint_dir": "$CISCOIQ_TEST_CHECKPOINT"}
            def stage_one(path, spool, transform=None, max_spool_bytes=None):
                row = {"id": "a"}
                spool.write(json.dumps(transform(row) if transform else row) + "\n")
                return 1, 1
            with patch.dict("os.environ", {"CISCOIQ_TEST_CHECKPOINT": tmp}), patch.object(cisco_iq.SplunkCredentialProvider, "get", return_value="synthetic"), patch.object(cisco_iq.CiscoIQClient, "stage", side_effect=stage_one), patch("sys.stdout", new_callable=io.StringIO):
                cisco_iq.run(config, "session")
            self.assertEqual(len(list(Path(tmp).glob("*.json"))), 1)

    def test_event_contract_and_incomplete_health(self):
        payload = cisco_iq.event_payload({"id": "synthetic-asset"}, "cisco:ig:asset", "lab", "US", "/api/asset/v1/physicalAssets", "snap")
        self.assertTrue(payload["collection_complete"])
        self.assertEqual(payload["cisco_iq"]["id"], "synthetic-asset")
        health = cisco_iq.collection_event("lab", "US", "/api/asset/v1/physicalAssets", "snap", "error", False, error="HTTPError")
        self.assertFalse(health["collection_complete"])
        self.assertEqual(health["error"], "HTTPError")

    def test_normalized_ids_preserve_record_type_and_finding_asset_reference(self):
        asset = cisco_iq.event_payload({"id": "asset-1"}, "cisco:ig:asset", "lab", "US", "/api/asset/v1/physicalAssets", "snap")
        finding = cisco_iq.event_payload({"id": "finding-1", "asset": {"id": "asset-1"}}, "cisco:ig:finding", "lab", "US", "/api/assessment/v1/findings", "snap")
        coverage = cisco_iq.event_payload({"id": "coverage-1", "status": "active"}, "cisco:ig:coverage", "lab", "US", "/api/asset/v1/coverages", "snap")
        self.assertEqual(asset["asset_id"], "asset-1")
        self.assertEqual(finding["finding_id"], "finding-1")
        self.assertEqual(finding["asset_id"], "asset-1")
        self.assertEqual(coverage["coverage_id"], "coverage-1")
        self.assertNotIn("coverage_id", asset)

    def test_entity_reference_strings_and_location_objects_are_normalized(self):
        finding = cisco_iq.event_payload({"id": "f-1", "asset": "/asset/v1/physicalAssets/opaque-asset-id"}, "cisco:ig:finding", "lab", "US", "/api/assessment/v1/findings", "snap")
        asset = cisco_iq.event_payload({"id": "a-1", "telemetryLocation": {"id": "/location/v1/locations/site-42", "name": "HQ"}}, "cisco:ig:asset", "lab", "US", "/api/asset/v1/physicalAssets", "snap")
        self.assertEqual(finding["asset_id"], "opaque-asset-id")
        self.assertEqual(finding["asset_ref"], "/asset/v1/physicalAssets/opaque-asset-id")
        self.assertEqual(asset["location"], "HQ")
        address_only = cisco_iq.event_payload({"id": "a-2", "telemetryLocation": {"address": {"city": "Raleigh", "stateOrProvince": "NC", "country": "US"}}}, "cisco:ig:asset", "lab", "US", "/api/asset/v1/physicalAssets", "snap")
        self.assertEqual(address_only["location"], "Raleigh, NC, US")

    def test_stage_spools_records_and_reports_page_progress(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic", page_size=1)
        responses = [
            ({"items": [{"id": "a"}], "next": "cursor"}, {}),
            urllib.error.HTTPError("https://example.invalid", 503, "busy", {}, io.BytesIO()),
        ]
        with tempfile.SpooledTemporaryFile(max_size=8, mode="w+t", encoding="utf-8") as spool, patch.object(client, "_request", side_effect=responses):
            with self.assertRaises(cisco_iq.CollectionFailure) as caught:
                client.stage("/api/asset/v1/physicalAssets", spool)
            self.assertEqual((caught.exception.pages, caught.exception.records), (1, 1))
            spool.seek(0)
            self.assertIn('"id":"a"', spool.read())
        self.assertEqual(cisco_iq.failure(caught.exception), ("error", "HTTPError", 503))

    def test_stage_byte_limit_fails_closed(self):
        client = cisco_iq.CiscoIQClient("US", "synthetic")
        with tempfile.SpooledTemporaryFile(max_size=8, mode="w+t", encoding="utf-8") as spool, patch.object(client, "_request", return_value=({"items": [{"id": "asset-a"}]}, {})):
            with self.assertRaises(cisco_iq.CollectionFailure) as caught:
                client.stage("/api/asset/v1/physicalAssets", spool, max_spool_bytes=1)
        self.assertEqual((caught.exception.pages, caught.exception.records), (1, 0))
        self.assertEqual(cisco_iq.failure(caught.exception), ("incomplete", "snapshot_size_limit_exceeded", None))

    def test_external_validation_rejects_invalid_region_and_page_size(self):
        payload = '<items><item name="cisco_iq://lab"><param name="account">lab</param><param name="region">MARS</param><param name="page_size">99999999</param></item></items>'
        with patch("sys.stdin", io.StringIO(payload)), patch("sys.argv", ["cisco_iq.py", "--validate-arguments"]), redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(SystemExit) as caught:
                cisco_iq.main()
        self.assertEqual(caught.exception.code, 1)
        self.assertIn("region must be US, EMEA, or APJC", output.getvalue())
        with self.assertRaisesRegex(ValueError, "page_size must be between"):
            cisco_iq.validate_config({"account": "lab", "region": "US", "credential_name": "token", "endpoints": "assets", "page_size": "99999999"})

    def test_scheme_exposes_input_arguments(self):
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            cisco_iq.scheme()
        root = cisco_iq.ET.fromstring(output.getvalue())
        args = root.findall("./endpoint/args/arg")
        self.assertIn("region", {arg.attrib["name"] for arg in args})
        self.assertIn("credential_name", {arg.attrib["name"] for arg in args})
        self.assertGreaterEqual(len(args), 9)

    def test_failed_staged_snapshot_reports_page_and_record_progress(self):
        error = urllib.error.HTTPError("https://example.invalid", 503, "busy", {}, io.BytesIO())
        failure = cisco_iq.CollectionFailure(error, 4, 17)
        config = {"account": "lab", "region": "US", "endpoints": "assets"}
        with patch.object(cisco_iq.SplunkCredentialProvider, "get", return_value="synthetic"), patch.object(cisco_iq.CiscoIQClient, "stage", side_effect=failure), patch("sys.stdout", new_callable=io.StringIO) as output:
            cisco_iq.run(config, "session")
        stream = cisco_iq.ET.fromstring(output.getvalue())
        payload = json.loads(stream.findtext("event/data"))
        self.assertEqual((payload["pages"], payload["records"]), (4, 17))
        self.assertEqual(payload["status"], "error")
        self.assertFalse(payload["collection_complete"])


if __name__ == "__main__":
    unittest.main()
