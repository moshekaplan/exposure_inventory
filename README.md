# Exposure inventory

[![CI](https://github.com/moshekaplan/exposure_inventory/actions/workflows/ci.yml/badge.svg)](https://github.com/moshekaplan/exposure_inventory/actions/workflows/ci.yml) [![CodeQL](https://github.com/moshekaplan/exposure_inventory/actions/workflows/codeql.yml/badge.svg)](https://github.com/moshekaplan/exposure_inventory/actions/workflows/codeql.yml)

Maintains an inventory of internet-facing IT and OT systems by combining:

- **Firewalls:** Palo Alto Panorama: security rules, NAT rules, and services on the firewall itself
- **DNS:** every hostname in your zones, from Akamai Edge DNS and zone files exported by other providers
- **Akamai Property Manager:** which origin server is behind each hostname
- **Akamai Application Security:** which hostnames are limited to your trusted range

Every conclusion links to the rules, records and Akamai configurations behind it. The tool only reads from these systems.

## Try it

```sh
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/exposure-inventory -c examples/demo/config.yaml
```

The demo uses synthetic data and needs no credentials. Open `examples/demo/reports/inventory-latest.html`.

## Set it up

1. Copy `config.example.yaml` to `config.yaml`. Set your zones, trusted ranges and owned ranges.
2. Export the **running** configuration from Panorama (*Panorama > Setup > Operations > Export named Panorama configuration snapshot*, `running-config.xml`). An export from a single firewall is rejected because it lacks the rules Panorama pushed.
3. Create an Akamai API client with **read-only** access to Edge DNS, Application Security, Network Lists and Property Manager. Save its credentials in `~/.edgerc` and run `chmod 600 ~/.edgerc`.
4. Add your Site Shield ranges to `akamai.origin_access_ranges`. Without them, origins that admit only Akamai are reported as directly exposed.
5. Run `exposure-inventory -c config.yaml --check-config`, then `exposure-inventory -c config.yaml -v`.

To read from Panorama directly, set `source: api` and `api_host`, and put the key of a read-only administrator in the `PANORAMA_API_KEY` environment variable. TLS certificates are always verified.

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

Schedule the tool, for example with cron:

```cron
0 6 * * * cd /opt/exposure_inventory && .venv/bin/exposure-inventory -c config.yaml
```

With `source: file`, the firewall data is only as fresh as the last export. Each run compares itself with the previous one and reports new, changed and removed assets. `reports/state.json` holds the first- and last-seen dates, so back it up. Old timestamped reports are not deleted automatically.

| Exit code | Meaning |
|---|---|
| 0 | Complete |
| 2 | Could not run (configuration or state file problem) |
| 3 | Finished, but a source failed or was incomplete |

If a source fails, assets that depended on it and are missing from the run are kept and marked **stale**, not removed.

## How to read the results

| Status | Meaning |
|---|---|
| `exposed_direct` | The firewall admits outside sources, a firewall service is reachable, or DNS points to a system hosted elsewhere |
| `exposed_via_akamai` | Reachable through Akamai without an IP restriction |
| `needs_review` | Evidence is incomplete or conflicting |
| `restricted` | Every known path is limited to the trusted range; potentially out of scope |
| `no_exposure_found` | Known from DNS, but no path from outside was found |

A hostname that Akamai restricts is still `exposed_direct` if its origin can be reached without Akamai. Hostnames and addresses are separate, linked assets, so counts are not a count of physical systems.

### Which rules match

Enabled allow rules from an external or partner zone (or `any`) match if **any part** of the source is outside RFC1918 and the trusted ranges. Address groups, tag-based groups, ranges, regions and FQDNs are expanded. Rules limited to the trusted range are listed separately, as evidence for `restricted`.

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

## Limits

- Panorama shows what was committed, not necessarily what was pushed. Rules created locally on a firewall are not visible.
- External dynamic lists, built-in regions and dynamic group members registered at runtime are not in the export. Rules that depend on them are matched or sent to review, never dropped.
- Earlier deny rules are reported. Only a single earlier rule that covers everything counts as blocking, and the asset then goes to review.
- Akamai custom rules and Property Manager rules based on client addresses are flagged for review, not interpreted.
- Subdomains delegated to a provider that is not a configured DNS source are reported as warnings.
- This is configuration analysis. It does not scan or connect to the systems it finds.

Reports describe your attack surface. They are written with owner-only permissions; store and share them accordingly.

## Development

Run the same checks as CI:

```sh
.venv/bin/pip install -e '.[dev]'
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy && .venv/bin/python -m pytest --cov
```

To release, update `__version__` in `exposure_inventory/__init__.py`, then push a matching tag such as `v0.2.0`. If all checks pass, GitHub Actions publishes a release with the built package.

Parts of the Panorama hierarchy handling are adapted from the CC0-licensed [palo_alto_firewall_analyzer](https://github.com/moshekaplan/palo_alto_firewall_analyzer).
