import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const baseUrl = new URL(process.env.SPLUNK_SMOKE_WEB_URL || "http://127.0.0.1:18000");
const password = process.env.SPLUNK_SMOKE_PASSWORD;
const account = process.env.SPLUNK_E2E_ACCOUNT;
const index = process.env.SPLUNK_E2E_INDEX;
const token = process.env.SPLUNK_E2E_TOKEN;
const browserPath = process.env.SPLUNK_SMOKE_BROWSER_PATH;
const rotate = process.argv.includes("--rotate");
const edit = rotate || process.argv.includes("--edit");

assert(password, "SPLUNK_SMOKE_PASSWORD is required");
assert(account, "SPLUNK_E2E_ACCOUNT is required");
assert(index, "SPLUNK_E2E_INDEX is required");
assert(token, "SPLUNK_E2E_TOKEN is required");

function redact(value) {
  const message = value instanceof Error ? value.message : String(value);
  return message.replaceAll(token, "[REDACTED]").replaceAll(password, "[REDACTED]");
}

async function main() {
  const browser = await chromium.launch({
    headless: true,
    ...(browserPath ? { executablePath: browserPath } : { channel: "chrome" }),
  });
  try {
    const page = await browser.newPage({ ignoreHTTPSErrors: true });
    page.setDefaultTimeout(30000);
    const loginUrl = new URL("/en-US/account/login", baseUrl);
    await page.goto(loginUrl.href, { waitUntil: "domcontentloaded" });
    await page.locator('input[name="username"]').fill("admin");
    await page.locator('input[name="password"]').fill(password);
    await Promise.all([
      page.waitForURL((url) => !url.pathname.includes("/account/login"), { waitUntil: "domcontentloaded" }),
      page.locator('button[type="submit"], input[type="submit"]').first().click(),
    ]);

    const setupUrl = new URL("/en-US/app/CiscoIQTA/cisco_iq_setup", baseUrl);
    await page.goto(setupUrl.href, { waitUntil: "domcontentloaded" });
    await page.locator("#ciq-setup-form").waitFor({ state: "visible" });
    const submit = page.locator("#ciq-submit");
    await page.waitForFunction(() => {
      const button = document.querySelector("#ciq-submit");
      return !button.disabled || document.querySelector("#ciq-status")?.dataset.kind === "error";
    });
    assert.equal(await submit.isEnabled(), true, await page.locator("#ciq-status").innerText());
    if (edit) {
      await page.locator("#ciq-connection").selectOption({ label: account + " (US)" });
      assert.equal(await page.locator("#ciq-token").inputValue(), "", "existing token was shown");
      assert.equal(await page.locator("#ciq-token").getAttribute("required"), null);
      if (rotate) await page.locator("#ciq-token").fill(token);
    } else {
      await page.locator("#ciq-account").fill(account);
      await page.locator("#ciq-region").selectOption("US");
      await page.locator("#ciq-token").fill(token);
    }
    const advanced = page.locator("#ciq-advanced");
    if (await advanced.getAttribute("open") === null) {
      await advanced.locator("summary").click();
    }
    if (edit) {
      assert.equal(await page.locator("#ciq-index").inputValue(), index);
      assert(await page.locator("#ciq-catalogs").isChecked());
      await page.locator("#ciq-interval").fill("2");
    } else {
      await page.locator("#ciq-index").fill(index);
      await page.locator("#ciq-catalogs").check();
    }
    await submit.click();
    const result = page.locator('#ciq-status[data-kind="error"], #ciq-status[data-kind="success"]');
    await result.waitFor({ state: "visible" });
    assert.equal(await result.getAttribute("data-kind"), "success", await result.innerText());
    await page.locator('#ciq-setup-form[aria-busy="false"]').waitFor({ state: "visible" });
    await page.locator("#ciq-open-health").waitFor({ state: "visible", timeout: 30000 });
    assert.equal(await page.locator("#ciq-token").inputValue(), "", "setup form retained the API token");

    assert.equal(await page.locator("#ciq-connection option:checked").textContent(), account + " (US)");
    console.log(rotate ? "PASS Cisco IQ setup rotated the saved token"
      : edit ? "PASS Cisco IQ setup edited the input without asking for its saved token"
      : `PASS Cisco IQ setup created ${account} in ${index} with catalogs enabled`);
  } finally {
    await browser.close();
  }
}

try {
  await main();
} catch (error) {
  console.error(`Cisco IQ setup smoke test failed: ${redact(error)}`);
  process.exitCode = 1;
}
