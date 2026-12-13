# Local Splunk smoke test

Run `make splunk-smoke` with Docker, Python 3, Node.js 20 or newer with npm, and Google Chrome installed. The target starts the pinned Splunk Enterprise 10.6.0.5 image as `ciscoiqta-splunk-test`, accepts the startup license and general terms, and installs the built `.spl` through the image's app installation workflow. The image uses Linux AMD64, which requires x86 emulation when Docker runs on ARM. See [Splunk's Docker documentation](https://help.splunk.com/en/splunk-enterprise/administer/install-and-upgrade/10.6/install-splunk-enterprise-in-virtual-and-containerized-environments/deploy-and-run-splunk-enterprise-inside-a-docker-container).

The check compares the installed files against the archive, verifies modular input registration and disabled input stanzas through Splunk REST, and opens Data Inputs and the four dashboards in a headless browser. The inputs stay disabled, so this check requires no Cisco IQ credential and does not exercise data collection.

The container stays running after the check. Open [local Splunk Web](http://127.0.0.1:18000), sign in as `admin`, and read the generated password from `dist/.splunk-smoke/admin-password`. The management API is also bound to loopback on port 18089. Run `make splunk-smoke` again to recheck the same install. To test a changed package or free the ports, run `make splunk-smoke-clean` to remove the test container and its Docker volumes.

Run `make package` to rebuild the installable `.spl` under `dist/`, or `make package-check` to inspect the archive without writing it. Set `SPLUNK_SMOKE_TIMEOUT` to change the 300-second startup limit. Set `SPLUNK_SMOKE_BROWSER_PATH` if Chrome is installed at a custom path.

## End-to-end test with a mock Cisco IQ API

Run `make splunk-e2e` with the same prerequisites plus the `openssl` command. The target creates or reuses a separate local Splunk container at [port 18100](http://127.0.0.1:18100). Inside it, all Cisco IQ regional hostnames resolve to loopback. A temporary HTTPS mock handles the US hostname and checks the bearer token and region header. The test places its generated certificate in the container's trust bundle for the run.

The test signs in to Splunk Web and uses **Configure Cisco IQ** in Chrome to save a temporary connection with a synthetic token. It waits for Splunk to index two paginated asset records, seven related feed records, and eight successful collection events. It checks record counts, sourcetypes, and snapshot IDs. After disabling the test input, it verifies that editing with a blank token preserves the saved credential and that rotation replaces it. It then opens the four dashboards and checks for fixture values in **By model**, **Lifecycle milestones**, **Recent findings**, and **Latest state**. Each run uses a unique account so earlier test data cannot satisfy these checks.

The temporary input, credential, mock server, and mock certificate are removed after the run. The E2E container and indexed fixture events stay available for inspection. Sign in as `admin` with the password in `dist/.splunk-e2e/admin-password`. The test prints the link for the indexed run. Run `make splunk-e2e-clean` to remove that container and its volumes, including all fixture data. The separate `make splunk-smoke` container is unaffected.
