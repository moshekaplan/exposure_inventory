# Exposure inventory

[![CI](https://github.com/moshekaplan/exposure_inventory/actions/workflows/ci.yml/badge.svg)](https://github.com/moshekaplan/exposure_inventory/actions/workflows/ci.yml) [![CodeQL](https://github.com/moshekaplan/exposure_inventory/actions/workflows/codeql.yml/badge.svg)](https://github.com/moshekaplan/exposure_inventory/actions/workflows/codeql.yml)

Maintains an inventory of internet-facing IT and OT systems by combining:

- **Firewalls:** Palo Alto Panorama: security rules, NAT rules, and services on the firewall itself
- **DNS:** every hostname in your zones, from Akamai Edge DNS and zone files exported by other providers
- **Akamai Property Manager:** which origin server is behind each hostname
- **Akamai Application Security:** which hostnames are limited to your trusted range

Every conclusion links to the rules, records and Akamai configurations behind it. The tool only reads from these systems.

## Try it

You need Python 3.10 or newer. Run the commands from the project directory.

**Windows** (PowerShell):

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -e .
.venv\Scripts\exposure-inventory -c examples\demo\config.yaml
Invoke-Item examples\demo\reports\inventory-latest.html
```

**Linux or macOS:**

```sh
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/exposure-inventory -c examples/demo/config.yaml
```

The demo uses synthetic data and needs no credentials. The report is `examples/demo/reports/inventory-latest.html`.

There is no need to activate the virtual environment. Below, `exposure-inventory` stands for `.venv\Scripts\exposure-inventory` on Windows and `.venv/bin/exposure-inventory` elsewhere.

## Set it up

1. Copy `config.example.yaml` to `config.yaml`. Set your zones, trusted ranges and owned ranges.
2. Export the **running** configuration from Panorama (*Panorama > Setup > Operations > Export named Panorama configuration snapshot*, `running-config.xml`). An export from a single firewall is rejected because it lacks the rules Panorama pushed.
3. Create an Akamai API client with **read-only** access to Edge DNS, Application Security, Network Lists, Property Manager and, if you use it, Site Shield. Save its credentials in `.edgerc` in your home directory (`%USERPROFILE%\.edgerc` on Windows) and restrict access to it:
   - Windows (PowerShell): `icacls "$HOME\.edgerc" /inheritance:r /grant:r "${env:USERNAME}:F"`
   - Linux or macOS: `chmod 600 ~/.edgerc`
4. If Akamai connects to your origins from ranges other than Site Shield or Origin IP ACL, add them to `akamai.origin_access_ranges`.
5. Run `exposure-inventory -c config.yaml --check-config`, then `exposure-inventory -c config.yaml -v`.

To read from Panorama directly, set `source: api` and `api_host`, and put the key of a read-only administrator in the `PANORAMA_API_KEY` environment variable. To set the key for the current session:

```powershell
$env:PANORAMA_API_KEY = Read-Host "API key"    # Windows (PowerShell)
```

```sh
read -rs PANORAMA_API_KEY && export PANORAMA_API_KEY    # Linux or macOS
```

**Certificate errors** (`SSLError`) usually mean that Panorama uses an internal CA, or that a proxy inspects traffic to Akamai. Save that CA certificate as a PEM file and use it:

- Panorama: set `api_ca_bundle` to the file.
- Akamai: set the `REQUESTS_CA_BUNDLE` environment variable to the file.

As a last resort, `--no-verify-ssl` turns off certificate checks for both. Anyone on the network path could then read the Panorama API key or alter the data, so use it only for a test on a network you trust. The report records that it was used.

**Windows paths in `config.yaml`:** write `C:/exports/running-config.xml`, or use single quotes: `'C:\exports\running-config.xml'`. In double quotes, YAML treats backslashes as escape characters. Relative paths start from the directory of the configuration file.

### Several firewalls or DNS providers

Make `firewall` a list to combine several firewalls, each with its own zones. Give each a `name`; the first can stay unnamed to keep its history if you started with one.

```yaml
firewall:
  - type: panorama
    xml_path: hq.xml
  - type: panorama
    name: plant
    xml_path: plant.xml
    zones: {external: [Internet], partner: []}

dns_sources:
  - type: zone_file
    files: {example.net: zones/example.net.zone}
```

A system counts as exposed if **any** firewall exposes it. If one firewall cannot be read, nothing is marked `restricted` on the word of the others.

To support another firewall vendor or DNS provider, see [docs/ADDING_SOURCES.md](docs/ADDING_SOURCES.md).

## Keep it current

Schedule the tool to run daily.

**Windows** (Task Scheduler, from PowerShell; adjust the directory):

```powershell
$dir = "C:\exposure_inventory"
$action = New-ScheduledTaskAction -Execute "$dir\.venv\Scripts\exposure-inventory.exe" -Argument "-c config.yaml" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -Daily -At 6am
Register-ScheduledTask -TaskName "Exposure inventory" -Action $action -Trigger $trigger
```

This runs only while you are logged on. To change that, select *Run whether user is logged on or not* in the task's properties. The task must run as the user whose home directory holds `.edgerc`. It does not see variables set with `$env:`; if you use the Panorama API, set `PANORAMA_API_KEY` as a user environment variable. Windows stores it unencrypted in that user's registry.

**Linux** (cron):

```cron
0 6 * * * cd /opt/exposure_inventory && .venv/bin/exposure-inventory -c config.yaml
```

With `source: file`, the firewall data is only as fresh as the last export. Each run compares itself with the previous one and reports new, changed and removed assets. `reports/state.json` holds the first- and last-seen dates, so back it up. Old timestamped reports are not deleted automatically.

The exit code is in `$LASTEXITCODE` in PowerShell, in *Last Run Result* in Task Scheduler, and in `$?` in Linux shells.

| Exit code | Meaning |
|---|---|
| 0 | Complete |
| 2 | Could not run (configuration or state file problem) |
| 3 | Finished, but a source failed or was incomplete |

If a source fails, assets that depended on it and are missing from the run are kept and marked **stale**, not removed.

## How to read the results

| Status | Meaning |
|---|---|
| `exposed_direct` | The firewall admits outside sources, a firewall service is reachable, or (if external systems are included) DNS points to a system hosted elsewhere |
| `exposed_via_akamai` | Reachable through Akamai without an IP restriction |
| `needs_review` | Evidence is incomplete or conflicting |
| `restricted` | Every known path is limited to the trusted range; potentially out of scope |
| `no_exposure_found` | Known from DNS, but no path from outside was found |

The HTML report hides `restricted` systems at first. To see them, select the *Restricted* count at the top or change the status filter. The JSON report always has them.

A hostname that Akamai restricts is still `exposed_direct` if its origin can be reached without Akamai. An address is listed under the hostnames that point to it, not as an entry of its own. It gets its own entry if no hostname is known for it, or for a range, if part of it has none. Akamai's own names, such as `x.akadns.net` or `x.edgekey.net`, are likewise listed under the websites that use them. Hostnames that share an address are listed separately, because Akamai can treat them differently, so counts are not a count of physical systems.

### Which rules match

Enabled allow rules from an external or partner zone (or `any`) match if **any part** of the source is outside RFC1918, `trusted_public_ranges` and `owned_public_ranges`. Here and in the report, "the trusted range" means both settings together. Address groups, tag-based groups, ranges, regions and FQDNs are expanded. Any region as a source, built-in or defined by you, is assumed to include untrusted public addresses. Rules limited to the trusted range are never an issue, whatever their destination: known systems they lead to are `restricted`, and destinations that do not resolve or are otherwise unknown are ignored.

### Exposed services

Each entry shows the applications and ports that outsiders can use, combined from the rules that let them in, and services of the firewall itself such as a VPN portal. Application and service groups are expanded.

- "default ports" means the rule uses `application-default`: each application only on its usual ports. The export does not list those ports.
- Application filters are shown by name, because the applications they select are not in the export.
- "through Akamai" marks what Akamai's servers can reach on the origin. Visitors only get what the Akamai property serves.
- Rules for trusted sources are not included. Users, URL categories and schedules that narrow a rule are shown with the rule.

This is what the rules allow, not what is actually running. Systems outside the firewall have no such information.

### Ranges

Exposure of one address does not count against the range around it. If a rule limits a /16 to the trusted range and another opens one address in it, the address is `exposed_direct` and the /16 stays `restricted`, with a note and a link to the address. A NAT rule for a range adds only the addresses that security rules allow.

An address object such as `198.51.5.7/16` matches the whole /16, although it looks like one address. The report warns about these.

### Which systems are yours

Only systems in RFC1918 or your `owned_public_ranges` are reported. The trusted ranges, the firewall's own addresses and NAT addresses that lead to internal systems count as yours too. Left out are:

- rule destinations elsewhere, such as a rule from any zone to a cloud service. Of a range that is partly yours, only your part is reported.
- rules with an open or unknown destination that lead only to external zones
- hostnames whose addresses are all elsewhere, such as an alias to a SaaS provider

Some hostnames stay even if they lead elsewhere: those served through Akamai, and those that do not resolve, which may be open to takeover. The report lists everything left out under "Not your systems". Check it once for a range you forgot to configure.

Nothing is left out if `owned_public_ranges` is empty or a firewall could not be read. Set `exclude_external_systems: false` to include systems hosted elsewhere.

### Origins that admit only Akamai

If the outside sources of a rule are all addresses from which Akamai connects to origins, the system is judged by the access rules at Akamai of every hostname that uses it as its origin. It is `exposed_via_akamai` if Akamai lets anyone in, and `restricted` if Akamai admits only the trusted range. If no hostname uses it, it is `needs_review`. The addresses are:

- your **Site Shield** maps, read from Akamai in each run, including proposed ranges
- the published **Origin IP ACL** list, which is part of the tool; `akamai.origin_ip_acl: false` turns it off
- anything in `akamai.origin_access_ranges`

Ranges that Akamai removed from the Origin IP ACL list in July 2025 do not count, because other Akamai services use them now. If a rule admits them or other addresses besides Akamai, the system stays `exposed_direct` and "Why" names them.

Other Akamai customers connect from the same addresses, so someone could point their own Akamai configuration at your origin and skip your WAF. The tool cannot see whether an origin rejects such requests, for example by checking a client certificate or a secret header.

### Sites that only redirect

A site is left out if Akamai answers every outside visitor with a redirect to another site, such as `old.site.com` to `www.site.com`. The report lists these under "Sites that only redirect", with the rule responsible. The redirect can apply to:

- **everyone**
- **everyone outside the trusted range**, by a client IP condition. If the origin can be reached without Akamai, or that cannot be ruled out, the site stays in the inventory.

The usual ways to write such an access check are understood: a redirect for addresses that are not on the list, a redirect for all that is switched off for the list, and a variable that is set for the list and checked later. The approved list must lie within your trusted ranges. If it does not, the site stays in the inventory, and "Why" names the other addresses, so you can add them to `trusted_public_ranges` if you trust them.

Advanced matches (`matchAdvanced`, raw XML) are understood if they consist of a request type and network lists (`list-names`). The tool reads those lists from Akamai. If it does not know some part of the XML, the site stays in the inventory and "Why" names that part. If `check-ips` lets a forwarded address count, the site is marked, because visitors may be able to forge the `X-Forwarded-For` header.

The redirect must certainly cover all outsiders and all paths, so these do not count: redirects to the same site (such as HTTP to HTTPS), for some paths only, or with conditions the tool does not know. Redirects made by an Edge Redirector policy, an EdgeWorker or the origin itself are not visible to the tool; use `suppress` for those. A site's DNS must point to Akamai.

Set `akamai.exclude_redirecting_sites: false` to keep these sites.

### Private destinations

The internet cannot route to RFC1918 addresses, so by default they are left out of the inventory when a rule admits only external zones. The affected rules are listed at the top of the report, as they are often mistakes or leftovers. Systems published through destination NAT are not affected: PAN-OS rules match their public address.

Private destinations are kept as `needs_review` if the Panorama templates show another way in: a tunnel interface in the external zone, or signs that a device in front of the firewall does the NAT (a private or dynamic outside address, or virtual wire), as is common in the cloud. Partner zones are never filtered, because partners often connect over a VPN or private circuit.

Set `exclude_private_external_destinations: false` to keep all of them for review.

### Owners and notes

Set `overrides_path` to a file that adds owners and notes to assets:

```yaml
- match: scada.example.com     # hostname pattern, address or range
  owner: Plant engineering
  notes: Reviewed 2026-01
```

### Suppress findings

List rules, addresses or hostnames under `suppress` to leave them out of the inventory:

```yaml
suppress:
  - rule: Guest wifi*                # name (* and ? are wildcards) or UUID
    device_group: Branches           # optional, as is 'firewall'
    reason: Accepted risk, ticket 1234
  - address: 198.51.100.7            # address, range or CIDR
    reason: Honeypot
  - hostname: "*.test.example.com"
    reason: Lab systems
```

| Entry | What is suppressed |
|---|---|
| `rule` | The rule is ignored. Systems reported only because of it are suppressed; systems with another exposure stay, judged on that alone. |
| `address` | Addresses and firewall services inside the range, and hostnames that point only there. Hostnames served through Akamai stay. |
| `hostname` | The hostname only. If no other hostname points to its addresses, they then get their own entries; suppress them too if needed. |

Nothing is deleted. The report lists every suppression with its reason and what it matched, and the JSON has the systems under `suppressed_assets`. They are not counted and never become `restricted` because of a suppression. Entries that match nothing cause a warning.

### DNS lookups

Live DNS is used only for names that can affect the result: FQDN objects in enabled rules that apply to an external or partner zone, and hostnames, alias targets and Akamai origins that your DNS sources do not answer. Each name is looked up once per run, 16 at a time. The JSON report lists every lookup under `evidence.dns_lookups`. Names listed in `dns.hosts` are never looked up.

## Limits

- Panorama shows what was committed, not necessarily what was pushed. Rules created locally on a firewall are not visible.
- External dynamic lists, built-in regions and dynamic group members registered at runtime are not in the export. Rules that depend on them are matched or sent to review, never dropped.
- Earlier deny rules are reported. Only a single earlier rule that covers everything counts as blocking, and the asset then goes to review.
- Akamai custom rules and Property Manager rules based on client addresses are flagged for review, not interpreted.
- Subdomains delegated to a provider that is not a configured DNS source are reported as warnings.
- This is configuration analysis. It does not scan or connect to the systems it finds.

Reports describe your attack surface. On Linux and macOS they are written with owner-only permissions. On Windows, do not rely on that: keep the output directory in a folder that only the right people can open.

## Development

Run the same checks as CI.

**Windows** (PowerShell):

```powershell
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\ruff check .
.venv\Scripts\ruff format --check .
.venv\Scripts\mypy
.venv\Scripts\python -m pytest --cov
```

**Linux or macOS:**

```sh
.venv/bin/pip install -e '.[dev]'
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy && .venv/bin/python -m pytest --cov
```

To release, update `__version__` in `exposure_inventory/__init__.py`, then push a matching tag such as `v0.2.0`. If all checks pass, GitHub Actions publishes a release with the built package.

Parts of the Panorama hierarchy handling are adapted from the CC0-licensed [palo_alto_firewall_analyzer](https://github.com/moshekaplan/palo_alto_firewall_analyzer).
