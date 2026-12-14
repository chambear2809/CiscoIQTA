import configparser
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


class PackageContractTests(unittest.TestCase):
    def test_app_and_inputs_are_present(self):
        app = ROOT / "default" / "app.conf"
        inputs = ROOT / "default" / "inputs.conf"
        self.assertTrue(app.is_file())
        self.assertTrue(inputs.is_file())
        self.assertIn("CiscoIQTA", app.read_text())
        self.assertIn("is_configured = 1", app.read_text())
        config = configparser.ConfigParser(interpolation=None)
        config.read(app)
        self.assertGreater(config.getint("install", "build"), 0)
        self.assertNotIn("checkpoint_dir =", inputs.read_text())
        self.assertIn("python.version = python3", inputs.read_text())
        text = inputs.read_text()
        self.assertIn("cisco_iq://", text)
        self.assertIn("interval", text)
        self.assertEqual(text.count("sourcetype = cisco:ig:collection"), 2)

    def test_dashboard_xml_is_well_formed_and_has_health_view(self):
        views = list((ROOT / "default" / "data" / "ui" / "views").glob("*.xml"))
        self.assertGreaterEqual(len(views), 4)
        all_xml = "\n".join(view.read_text() for view in views)
        for sourcetype in ("cisco:ig:asset", "cisco:ig:coverage", "cisco:ig:finding", "cisco:ig:lifecycle", "cisco:ig:collection"):
            self.assertIn(sourcetype, all_xml)
        self.assertIn("no_collection_events", all_xml)
        self.assertIn("no_findings", all_xml)
        for related in ("cisco:ig:procedure", "cisco:ig:advisory", "cisco:ig:field_notice"):
            self.assertIn(related, all_xml)
        for category in ("authorization_error", "unavailable", "incomplete"):
            self.assertIn(f'status="{category}"', all_xml)
        self.assertIn('status="rate_limited"', all_xml)
        self.assertIn("dedup account region source_endpoint", all_xml)
        self.assertIn("affected_assets", all_xml)
        self.assertIn("last successful", all_xml.lower())
        self.assertNotIn("appendpipe", all_xml.lower())
        affected_queries = [line for line in all_xml.splitlines() if "affected_assets" in line]
        self.assertTrue(affected_queries, "affected-assets KPI query is missing")
        for query in affected_queries:
            self.assertIn('account=$account|s$', query)
            self.assertIn('region=$region|s$', query)
        lifecycle_view = (ROOT / "default" / "data" / "ui" / "views" / "cisco_iq_lifecycle.xml").read_text()
        for endpoint in ("/api/asset/v1/coverages", "/api/product/v1/hardwareEndOfLifeBulletins", "/api/product/v1/softwareEndOfLifeBulletins"):
            self.assertIn(endpoint, lifecycle_view)
        for sentinel in ("no_coverage_events", "no_hardware_lifecycle_events", "no_software_lifecycle_events"):
            self.assertIn(sentinel, lifecycle_view)
        self.assertNotIn('"no_lifecycle_events"', lifecycle_view)
        self.assertNotIn('if(status="rate_limited","rate_limited",status=', lifecycle_view)
        for field in ("bulletin_number", "title", "product_id", "software_type", "major_software_version", "maintenance_version", "release_train", "next_milestone_name", "next_milestone_date"):
            self.assertIn(field, lifecycle_view)
        inventory_view = (ROOT / "default" / "data" / "ui" / "views" / "cisco_iq_inventory.xml").read_text()
        findings_view = (ROOT / "default" / "data" / "ui" / "views" / "cisco_iq_findings.xml").read_text()
        self.assertNotIn('AND model="$model$"', inventory_view)
        self.assertNotIn('AND severity="$severity$"', findings_view)
        self.assertIn('| search model=$model|s$', inventory_view)
        self.assertIn('| search severity=$severity|s$', findings_view)
        self.assertIn('coalesce(model,"unknown")', inventory_view)
        self.assertIn('coalesce(severity,"unknown")', findings_view)
        self.assertIn('<earliest>-90d</earliest>', inventory_view)
        self.assertIn('dedup account region source_endpoint snapshot_id finding_id', findings_view)
        self.assertIn("Related asset", findings_view)
        self.assertIn("Related security advisory", findings_view)
        self.assertIn("Related field notice", findings_view)
        self.assertNotRegex(all_xml, r'\$[A-Za-z_][A-Za-z0-9_]*\$(?!\|s\$)')
        self.assertIn('%Y-%m-%dT%H:%M:%S%Z', all_xml)
        health_view = (ROOT / "default" / "data" / "ui" / "views" / "cisco_iq_collection_health.xml").read_text()
        latest_state_panel = health_view.split("<title>Latest state</title>", 1)[1].split("</panel>", 1)[0]
        self.assertIn('"current"', latest_state_panel)
        self.assertIn('"stale"', latest_state_panel)
        self.assertIn('%Y-%m-%dT%H:%M:%S%Z', latest_state_panel)
        self.assertIn("| table account region source_endpoint state", latest_state_panel)
        outcomes_panel = health_view.split("<title>Outcomes</title>", 1)[1].split("</panel>", 1)[0]
        self.assertNotIn('"stale"', outcomes_panel)
        self.assertNotIn('"current"', outcomes_panel)
        saved_searches = (ROOT / "default" / "savedsearches.conf").read_text()
        self.assertNotIn("index=*", saved_searches)
        self.assertIn("index=main", saved_searches)
        self.assertIn("| table account region source_endpoint data_state", saved_searches)
        self.assertIn("| table account region source_endpoint state collected_at pages records error", lifecycle_view)
        self.assertEqual(saved_searches.count("join type=inner account region source_endpoint snapshot_id"), 2)
        self.assertIn("dedup account region source_endpoint snapshot_id asset_id", saved_searches)
        self.assertNotIn("dedup account region source_endpoint snapshot_id serial", saved_searches)
        for view in views:
            root = ET.parse(view).getroot()
            self.assertIn(root.tag, {"form", "dashboard"})
        self.assertTrue(any("health" in p.name.lower() for p in views))

    def test_factual_searches_require_exact_latest_success_snapshot(self):
        data_types = ("asset", "coverage", "finding", "lifecycle", "procedure", "advisory", "field_notice")
        health_filter = 'sourcetype="cisco:ig:collection"'
        factual_queries = []
        for view in (ROOT / "default" / "data" / "ui" / "views").glob("*.xml"):
            for node in ET.parse(view).iter("query"):
                query = node.text or ""
                occurrences = sum(
                    query.count(f'sourcetype="cisco:ig:{name}"')
                    for name in data_types
                )
                if occurrences:
                    factual_queries.append((view.name, query, occurrences))
        self.assertTrue(factual_queries)
        for view_name, query, occurrences in factual_queries:
            with self.subTest(view=view_name, query=query[:100]):
                # Inner joining data to the latest successful health snapshot
                # makes a zero-record snapshot replace old records and makes
                # records without a delivered success event disappear.
                self.assertGreaterEqual(query.count("join type=inner account region source_endpoint snapshot_id"), occurrences)
                self.assertGreaterEqual(query.count(f"{health_filter} status=success collection_complete=true"), occurrences)
                self.assertGreaterEqual(query.count("dedup account region source_endpoint | fields account region source_endpoint snapshot_id"), occurrences)

    def test_shipped_searches_use_only_new_sourcetypes(self):
        views = ROOT / "default" / "data" / "ui" / "views"
        searches = [
            node.text or ""
            for view in views.glob("*.xml")
            for node in ET.parse(view).iter("query")
        ]
        saved = configparser.ConfigParser(interpolation=None)
        saved.read(ROOT / "default" / "savedsearches.conf")
        searches.extend(saved[section]["search"] for section in saved.sections())
        for search in searches:
            with self.subTest(search=search[:120]):
                self.assertRegex(search, r'sourcetype="cisco:ig:[a-z_]+"')
                self.assertNotIn("cisco_iq:", search)

        props = configparser.ConfigParser(interpolation=None)
        props.read(ROOT / "default" / "props.conf")
        self.assertEqual(
            set(props.sections()),
            {f"cisco:ig:{name}" for name in (
                "asset", "coverage", "finding", "lifecycle", "collection", "procedure", "advisory", "field_notice",
            )},
        )

    def test_findings_catalog_health_panel_distinguishes_missing_feeds(self):
        findings = (ROOT / "default" / "data" / "ui" / "views" / "cisco_iq_findings.xml").read_text()
        self.assertIn("Reference catalog collection status", findings)
        for path in ("/api/system/v1/procedureDefs", "/api/product/v1/securityAdvisories", "/api/product/v1/fieldNotices"):
            self.assertIn(path, findings)
        self.assertIn("not_enabled_or_missing", findings)
        self.assertIn("criticality_importance criticality_role", findings)
        self.assertIn("coverage_href coverage_refs", findings)
        self.assertIn("coverage_href coverage_refs", (ROOT / "default" / "savedsearches.conf").read_text())

    def test_no_secret_like_literals(self):
        for path in (ROOT / "default").rglob("*"):
            if path.is_file():
                text = path.read_text(errors="ignore").lower()
                self.assertNotIn("bearer ey", text)
                self.assertNotIn("api_key=", text)


if __name__ == "__main__":
    unittest.main()
