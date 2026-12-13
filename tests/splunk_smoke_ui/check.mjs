import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const baseUrl = new URL(process.env.SPLUNK_SMOKE_WEB_URL || "http://127.0.0.1:18000");
const password = process.env.SPLUNK_SMOKE_PASSWORD;
const browserPath = process.env.SPLUNK_SMOKE_BROWSER_PATH;
const e2eAccount = process.env.SPLUNK_E2E_ACCOUNT;
const e2eIndex = process.env.SPLUNK_E2E_INDEX;
const e2eExpected = process.env.SPLUNK_E2E_EXPECTED ? JSON.parse(process.env.SPLUNK_E2E_EXPECTED) : {};
assert(password, "SPLUNK_SMOKE_PASSWORD is required");
if (e2eAccount || e2eIndex) {
  assert(e2eAccount && e2eIndex, "SPLUNK_E2E_ACCOUNT and SPLUNK_E2E_INDEX must be set together");
  assert(Object.keys(e2eExpected).length === 4, "SPLUNK_E2E_EXPECTED must contain all four dashboard routes");
}

const dashboards = [
  ["cisco_iq_inventory", "Cisco IQ Inventory Overview", [
    "Assets", "By model", "Status", "Collection evidence",
  ]],
  ["cisco_iq_lifecycle", "Cisco IQ Lifecycle and Coverage", [
    "Lifecycle milestones", "Coverage status", "Collection evidence", "Coverage collection state",
    "Hardware lifecycle collection state", "Software lifecycle collection state",
  ]],
  ["cisco_iq_findings", "Cisco IQ Assessment Findings", [
    "By severity", "By result", "Affected assets", "Recent findings", "Selected finding details",
    "Related asset", "Related security advisory", "Related field notice", "Collection evidence",
    "Reference catalog collection status",
  ]],
  ["cisco_iq_collection_health", "Cisco IQ Collection Health", [
    "Latest state", "Outcomes", "Records and pages", "Errors and incomplete snapshots",
    "Last successful collection",
  ]],
];
const unresolvedWithoutDrilldown = new Set([
  "Selected finding details", "Related asset", "Related security advisory", "Related field notice",
]);

async function navigate(page, path, formValues = {}) {
  const url = new URL(path, baseUrl);
  for (const [name, value] of Object.entries(formValues)) {
    url.searchParams.set(`form.${name}`, value);
  }
  const response = await page.goto(url.href, { waitUntil: "domcontentloaded" });
  assert(response?.ok(), `${path} returned HTTP ${response?.status() ?? "unknown"}`);
}

async function checkDashboard(page, route, title, panels, formValues = {}) {
  const errors = [];
  const onPageError = (error) => errors.push(error.message);
  const onResponse = (response) => {
    const url = new URL(response.url());
    if (url.origin !== baseUrl.origin || response.ok() || response.status() < 400) return;
    // Splunk 10.6 probes this optional setting when rendering classic dashboards.
    if (response.status() === 404 &&
        url.pathname === "/en-US/splunkd/__raw/services/configs/conf-limits/structured_data_service") return;
    errors.push(`HTTP ${response.status()} at ${url.pathname}`);
  };
  page.on("pageerror", onPageError);
  page.on("response", onResponse);
  try {
    await navigate(page, `/en-US/app/CiscoIQTA/${route}`, formValues);
    await page.getByText(title, { exact: true }).first().waitFor({ state: "visible" });
    const dashboardPanels = page.locator(".dashboard-panel");
    await Promise.all(panels.map((panel) =>
      dashboardPanels.getByText(panel, { exact: true }).first().waitFor({ state: "visible" })
    ));
    assert.equal(await dashboardPanels.count(), panels.length, `${title} panel count`);
    const pending = [];
    const deadline = Date.now() + 60000;
    while (Date.now() < deadline) {
      pending.length = 0;
      const panelText = await dashboardPanels.allInnerTexts();
      panelText.forEach((text, index) => {
        if (unresolvedWithoutDrilldown.has(panels[index])) return;
        if (/Waiting for data|Search is waiting for input|\d+(?:\.\d+)?% of the time range scanned/i.test(text)) {
          pending.push(panels[index]);
        }
      });
      if (!pending.length) break;
      await page.waitForTimeout(250);
    }
    assert.deepEqual(pending, [], `${title} still shows search progress or is waiting for input`);
    if (e2eAccount) {
      const expected = Object.entries(e2eExpected[route] || {});
      assert(expected.length > 0, `Missing expected fixture panels for ${route}`);
      for (const [panelTitle, markers] of expected) {
        assert(panels.includes(panelTitle) && markers.length > 0, `Invalid fixture checks for ${panelTitle}`);
        const panel = dashboardPanels.filter({ has: page.getByText(panelTitle, { exact: true }) });
        for (const marker of markers) {
          await panel.getByText(marker, { exact: true }).first().waitFor({ state: "visible" });
        }
      }
      console.log(`PASS ${title} displayed fixture data in ${expected.map(([panel]) => panel).join(", ")}`);
    }
    const text = await dashboardPanels.allInnerTexts();
    assert.doesNotMatch(text.join("\n"), /Error in '[^']+' command|Search failed|Error fetching search results/i);
    assert.deepEqual(errors, [], `${title} reported browser errors`);
    console.log(`PASS ${title} layout (${panels.length} visible panel headings)`);
  } finally {
    page.off("pageerror", onPageError);
    page.off("response", onResponse);
  }
}

const browser = await chromium.launch({
  headless: true,
  ...(browserPath ? { executablePath: browserPath } : { channel: "chrome" }),
});
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(30000);
  await navigate(page, "/en-US/account/login");
  await page.locator('input[name="username"]').fill("admin");
  await page.locator('input[name="password"]').fill(password);
  await Promise.all([
    page.waitForURL((url) => !url.pathname.includes("/account/login"), { waitUntil: "domcontentloaded" }),
    page.locator('button[type="submit"], input[type="submit"]').first().click(),
  ]);

  await navigate(page, "/en-US/manager/search/datainputstats");
  await page.getByRole("link", { name: "Cisco IQ", exact: true }).waitFor({ state: "visible" });
  await navigate(page, "/en-US/manager/CiscoIQTA/data/inputs/cisco_iq");
  for (const name of ["default", "reference_catalogs"]) {
    await page.getByRole("link", { name, exact: true }).waitFor({ state: "visible" });
  }
  console.log("PASS Cisco IQ Data Inputs page and both packaged stanzas");

  for (const [route, title, panels] of dashboards) {
    const formValues = e2eAccount && e2eIndex ? { account: e2eAccount, index: e2eIndex } : {};
    await checkDashboard(page, route, title, panels, formValues);
  }
  if (e2eAccount && e2eIndex) {
    console.log(`PASS E2E dashboard data for account ${e2eAccount} in index ${e2eIndex}`);
  }
} finally {
  await browser.close();
}
