# Cisco IQ modular input specification.
# The credential_name is a Splunk encrypted-storage name; the API token itself
# is never an input parameter or a value in inputs.conf.

[cisco_iq://<name>]
account = <string>
region = <string>
credential_name = <string>
endpoints = <string>
page_size = <integer>
max_pages = <integer>
timeout = <number>
retries = <integer>
max_spool_bytes = <integer>
splunk_ca_file = <string>
interval = <integer>
index = <string>
disabled = <boolean>
sourcetype = <string>

# Defaults used by the shipped [cisco_iq://default] stanza:
# account=default, region=US, credential_name=cisco_iq_api_key,
# endpoints=assets,coverages,findings,hardware_lifecycle,software_lifecycle,
# page_size=500 (1-50000), max_pages=1000 (1-1000), timeout=30 seconds (1-120),
# retries=3 (0-5), max_spool_bytes=536870912 (1 MiB-2 GiB),
# interval=3600 seconds (60 seconds-30 days).
# Optional catalog feed endpoints: procedures, security_advisories, field_notices.
# The shipped cisco_iq://reference_catalogs stanza is disabled and runs daily.
# The platform supplies checkpoint_dir as modular-input metadata; it is not
# configured as an input stanza parameter.
# splunk_ca_file is optional; by default the input uses
# $SPLUNK_HOME/etc/auth/cacert.pem when that file exists.
# region must be US, EMEA, or APJC. endpoints values are assets, coverages,
# findings, hardware_lifecycle, software_lifecycle, procedures,
# security_advisories, and field_notices.
