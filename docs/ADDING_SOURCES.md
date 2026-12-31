# Adding a source

A collector translates one vendor's data into the types in `exposure_inventory/models.py`. Everything else is shared: finding rules that admit outside sources, matching addresses, following DNS, evidence, history and reports. A new source should not need changes there.

```text
collectors/<vendor>  ->  models.py types  ->  policy.py, correlate.py  ->  reports
   (you write this)                              (shared, unchanged)
```

## Steps

1. Create `exposure_inventory/collectors/<vendor>.py` with an options dataclass and a `collect` function.
2. Register it in `exposure_inventory/collectors/__init__.py`, in `FIREWALL_TYPES` or `DNS_TYPES`. The key is the `type` used in the configuration file.
3. Add tests with a small synthetic configuration. `tests/test_sources.py` has a complete miniature firewall.
4. Describe the options in `config.example.yaml`.

The options dataclass defines the settings. Unknown settings and wrong types are rejected automatically. Use `path_option()` for file paths, and an optional `validate()` that raises `ValueError`. Read credentials from environment variables or files, never from the configuration.

If the source cannot be read, raise `SourceError`. If only part of it can, return what you have with `failed=True` and a warning. Both keep missing systems from being reported as removed or restricted.

## DNS

```python
def collect(options):  # -> DnsData
```

Return every zone and record set, with names and zones in lower case and without a trailing dot (`resolver.normalize`). List the zones you read, so delegated subdomains can be checked. `collectors/zone_file.py` is a short example.

## Firewalls

```python
def collect(options, settings, resolver):  # -> FirewallData
```

`settings` has the configured zones, and `verify_tls`, which is false if the user passed `--no-verify-ssl`. Use `resolver` for hostnames in rules, so lookups are cached and recorded. Lookups are slow: skip them for rules that are disabled or for which `settings.zone_roles(from_zones)` is empty, and give those a `Leaf` with `unresolved` set. Pass the remaining names to `resolver.prefetch()` first, which looks them up in parallel.

Get these right, because the analysis relies on them:

- **All rules, in evaluation order.** Include deny and disabled rules, and rules between inside zones. Do not filter; the analysis does. Return one `Policy` per firewall or group of identical firewalls. If a rule appears in several, use the same `location`, `rulebase` and `name`.
- **Destinations before NAT.** `destination` must hold the address that outside clients connect to. Some vendors write rules with the translated address; convert those using the NAT rules.
- **Zones.** Use `"any"` for all zones. If the vendor has interfaces instead of zones, use interface names.
- **Never drop what you cannot resolve.** Return a `Leaf` with `unresolved` set to the reason. An empty address set without a reason means "matches nothing" and hides exposure.
- **Applications and ports.** Fill in `ports`, and `expanded_applications` if rules can use application groups. The report shows them for every exposed system.
- **Implicit rules.** If the firewall allows traffic by default, add that as a last rule.
- **Evidence.** Build `chain` with `step()`, from the name in the rule to the final address, and set `xpath` to wherever an administrator can find the rule.

Also return, where the vendor supports them:

- `nat_rules`, to show internal systems
- `device_services`, such as VPN portals and management access on outside interfaces
- `private_paths` and `unchecked_zones`, which prevent private destinations from being excluded when a tunnel or upstream NAT makes them reachable. If you cannot check, put the external zones in `unchecked_zones`, so the report says so.

## CDN and WAF

These are not pluggable yet. Akamai's role as the system in front of an origin is part of the correlation and of the status `exposed_via_akamai`. Supporting another CDN means generalizing `akamai_property.py`, `akamai_appsec.py`, the edge hostnames in `dnsview.py`, and the Akamai wording and statuses in `correlate.py` and `policy.py`.
