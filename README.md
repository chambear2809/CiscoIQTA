# Cisco IQ Technical Add-on for Splunk

This app collects read-only Cisco IQ inventory, assessment, lifecycle, and collection-health events. It is designed for Splunk Enterprise and Splunk Cloud deployments where the modular input can reach the Cisco IQ regional API over HTTPS.

## Supported API contract

The input uses the versioned `GET` APIs documented by Cisco IQ:

| Data | Endpoint |
| --- | --- |
| Physical assets | `/api/asset/v1/physicalAssets` |
| Coverage | `/api/asset/v1/coverages` |
| Assessment findings | `/api/assessment/v1/findings` |
| Hardware lifecycle | `/api/product/v1/hardwareEndOfLifeBulletins` |
| Software lifecycle | `/api/product/v1/softwareEndOfLifeBulletins` |
| Assessment procedures | `/api/system/v1/procedureDefs` |
| Security advisories | `/api/product/v1/securityAdvisories` |
| Field notices | `/api/product/v1/fieldNotices` |

Regional hosts are `us-west-2.iq.cisco.com` (US), `eu-central-1.iq.cisco.com` (EMEA), and `ap-southeast-2.iq.cisco.com` (APJC). The request uses `Authorization: Bearer <token>` and `X-IQ-Region: US|EMEA|APJC`; TLS certificate validation remains enabled. The input sends `GET` requests only. Cisco IQ's `max` and `after` cursor and the response `Link` next relation are followed until the cursor is empty. Cursor loops, repeated pages, authorization failures, rate limits, and incomplete snapshots are surfaced as collection-health events.

Cisco's October 2026 release made the customer-facing APIs generally available and introduced API release notes. The July 2026 beta/public-preview v0 paths were scheduled for retirement on November 30, 2026. This TA targets the current supplied versioned `/v1` OpenAPI paths listed above; verify the live contract and release notes before upgrading:

- [Asset Management OpenAPI](https://iq.cisco.com/model/openapi/en/iq-asset.openapi-en.yaml)
- [Assessment OpenAPI](https://iq.cisco.com/model/openapi/en/iq-assessment.openapi-en.yaml)
- [Product OpenAPI](https://iq.cisco.com/model/openapi/en/iq-product.openapi-en.yaml)
- [System OpenAPI](https://iq.cisco.com/model/openapi/en/iq-system.openapi-en.yaml)
- [Cisco IQ endpoint and pagination guide](https://documentation.meraki.com/Platform_Management/Workflows/Targets/Target_Types/Cisco_IQ_Endpoint_Target)

## Credential and input setup

In Splunk Web, open **Cisco IQ TA → Configure Cisco IQ**. Enter an account label, choose a Cisco IQ region, and paste a read token. **Advanced settings** lets you choose an existing index, set the interval, or include the reference catalogs. Save to start collecting. Select a saved connection on the same screen to update it. Leave the token field blank to keep the saved token.

### Manual setup

Create an app-scoped credential in Splunk Web under **Settings > Credentials**. Use the API token as the password and grant read access to the role that runs this input. The app never stores a token in `default/`, dashboards, events, fixtures, or logs. At runtime the modular input resolves the secret through Splunk's encrypted credential store using its session key and the `server_uri` supplied by Splunk. The management connection verifies its certificate chain; loopback server URIs skip hostname matching because Splunk's built-in certificate is not issued to `127.0.0.1`. The input loads `$SPLUNK_HOME/etc/auth/cacert.pem` by default when present; set `splunk_ca_file` if the management certificate uses another CA bundle. Splunk's credential controls and network allow list still apply; see [Manage credentials used by apps and data inputs](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.6/manage-credentials-and-keys/manage-credentials-used-by-apps-and-data-inputs).

In Splunk Web, open **Settings > Data Inputs > Cisco IQ** and add an input. The scheme presents account, region, credential name, endpoints, pagination/retry settings, and the maximum staged bytes per endpoint. Create the named app-scoped credential first; the role running the input must be allowed to read that credential (Splunk REST capability `list_storage_passwords`). The shipped `cisco_iq://default` stanza is disabled. It covers assets, coverage, findings, and lifecycle bulletins. A separate disabled `cisco_iq://reference_catalogs` input runs daily and covers procedures, security advisories, and field notices; enable it if the token also has those read permissions and advisory drilldown is desired. Configure the account, region, credential name, and index consistently across the two inputs. The complete input specification is [README/inputs.conf.spec](README/inputs.conf.spec). Dashboard and saved-search queries default to index `main`; change their index filter or saved search definition if you route events elsewhere.

## Event contract

Events are JSON and use these sourcetypes:

- `cisco:ig:asset` — one physical asset record.
- `cisco:ig:coverage` — one documented coverage record.
- `cisco:ig:finding` — one assessment finding and its asset reference.
- `cisco:ig:lifecycle` — one hardware or software end-of-life bulletin.
- `cisco:ig:procedure` — one published assessment procedure with its advisory or field-notice reference when present.
- `cisco:ig:advisory` and `cisco:ig:field_notice` — published bulletin catalog records for finding drilldowns.
- `cisco:ig:collection` — one collection-health record per endpoint/run.

Since v1.2.0, new events use `cisco:ig:*`. Starting with v1.2.1, the bundled dashboards and saved searches use only this namespace. Older events retain `cisco_iq:*` and are available in Splunk Search while their index retains them.

Record events include `account`, `region`, `collected_at`, `snapshot_id`, `source_endpoint`, and `collection_complete`. The original API record is retained under `cisco_iq`; useful scalar fields are flattened when present. Coverage events retain the API's coverage status and relationships without inventing lifecycle fields. A record is never treated as an ADM observed-topology identity. A hostname or IP alone is not used to merge assets.

Only a fully paginated endpoint run emits record events with `collection_complete=true`. A failed or partial run emits collection-health evidence and does not claim that assets or findings are absent. Dashboards therefore distinguish no results from missing authorization, stale data, incomplete pagination, and collection errors.

Each modular-input invocation has a unique run ID included in the endpoint snapshot IDs. All records and the health event for one endpoint share that snapshot ID. A checkpoint is written only after the complete event stream is emitted; Splunk supplies the checkpoint directory as modular-input metadata. Checkpoints record completion metadata and are not offsets that suppress replay. Re-running after a failure can emit the same source records under a new snapshot ID, so delivery is at-least-once. Normalized API events are staged to a temporary spool before output. Memory stays bounded by one API page and small spool buffers, and `max_spool_bytes` caps each endpoint spool (512 MiB by default). A size-limit failure is reported as an incomplete snapshot. Collection-health `pages` and `records` on a failed run report successfully fetched/staged progress, though no record events from that incomplete API snapshot are emitted.

## Dashboards

Configure Cisco IQ saves the connection. Four operational views then show inventory, lifecycle and coverage, assessment findings, and collection health. Factual panels and saved searches join record events to the latest matching successful health event by account, region, endpoint, and snapshot ID. A successful empty snapshot therefore replaces older records, while records without a matching success event (including a truncated event stream) are hidden from the factual views. The health panels show empty snapshots and collection failures separately. Searches are bounded to 90 days; input intervals are limited to 30 days so an overdue last-success record remains visible within that range. Longer outages may outlast the view window. Choose the intended index to keep searches focused. Token values use Splunk's search-string escaping. The findings view drills into asset context, and its reference-feed health panel distinguishes missing or unhealthy catalog feeds from an empty related result. When the optional catalog input is enabled, the view also shows related procedure, advisory, and field-notice details. The collection-health view exposes the last successful run, errors, page counts, completeness, and event freshness.

## Validation and limitations

Run `make test` for offline tests and `make package` to build the installable `.spl`. Run `make splunk-e2e` to schedule the installed add-on against an HTTPS fixture, verify indexed events, and check the four dashboards in Chrome. See [local Splunk validation](tests/SPLUNK_SMOKE.md) for prerequisites and cleanup. The fixture uses synthetic data. Live Cisco IQ tenant behavior requires a separate test.

## License

This project is licensed under the [Apache License 2.0](LICENSE).
