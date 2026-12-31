"""Runs the collectors, correlates their results and assembles the report data."""

import logging
from collections import Counter

from . import __version__, policy
from .collectors import DNS_TYPES, FIREWALL_TYPES, akamai_appsec, akamai_dns, akamai_property
from .collectors.akamai_client import AkamaiError, create_client
from .collectors.base import SourceError
from .correlate import APPSEC, NEEDS_REVIEW, PROPERTY, RESTRICTED, STATUS_PRIORITY, Correlator, to_record
from .models import DnsData, FirewallData, assign_ids
from .resolver import Resolver

log = logging.getLogger(__name__)

SCHEMA_VERSION = 2
AKAMAI_DNS = "akamai_dns"
MATCHING = (policy.EXPOSED, policy.AKAMAI_ONLY, policy.UNCERTAIN)


def _collect(name, label, sources, function, empty):
    """Runs one collector. A failure is recorded and leaves the other sources usable."""
    log.info("Reading %s", label)
    try:
        data = function()
    except SourceError as exc:
        log.error("%s: %s", label, exc)
        sources[name] = {"label": label, "status": "failed", "error": str(exc), "warnings": []}
        return empty
    except (LookupError, TypeError, ValueError, AttributeError) as exc:
        log.exception("%s: unexpected data", label)
        sources[name] = {
            "label": label,
            "status": "failed",
            "warnings": [],
            "error": f"Unexpected data ({type(exc).__name__}: {exc})",
        }
        return empty
    sources[name] = {
        **getattr(data, "details", {}),
        "label": label,
        "status": "partial" if getattr(data, "failed", False) else "ok",
        "warnings": data.warnings,
    }
    for warning in data.warnings:
        log.warning("%s: %s", label, warning)
    return data


def _read_firewalls(config, resolver, sources):
    """Returns (settings, data) for every configured firewall, including failed ones."""
    firewalls = []
    for settings in config.firewalls:

        def read(settings=settings):
            data = FIREWALL_TYPES[settings.type].collect(settings.options, settings, resolver)
            return policy.analyze(data, settings, config)

        data = _collect(settings.key, settings.label, sources, read, FirewallData())
        for items in (data.rules, data.nat_rules, data.device_services):
            assign_ids(items, settings.key, qualified=bool(settings.name))
        sources[settings.key]["settings"] = {
            "external_zones": settings.external_zones,
            "partner_zones": settings.partner_zones,
            "exclude_private_partner_sources": settings.exclude_private_partner_sources,
            "exclude_private_external_destinations": settings.exclude_private_external_destinations,
        }
        firewalls.append((settings, data))
    return firewalls


def _read_akamai(config, client, sources):
    """Returns the DNS, property and security data. They share one connection."""
    dns, properties, appsec = DnsData(), akamai_property.PropertyData(), akamai_appsec.AppSecData()
    labels = {PROPERTY: "Akamai Property Manager", APPSEC: "Akamai Application Security"}
    if config.akamai.edge_dns:
        labels = {AKAMAI_DNS: "Akamai Edge DNS", **labels}
    if not config.akamai.enabled:
        sources.update({name: {"label": label, "status": "disabled", "warnings": []} for name, label in labels.items()})
        return dns, properties, appsec
    try:
        client = client or create_client(config.akamai)
    except AkamaiError as exc:
        log.error("Akamai: %s", exc)
        for name, label in labels.items():
            sources[name] = {"label": label, "status": "failed", "error": str(exc), "warnings": []}
        return dns, properties, appsec

    def collect(name, function, empty):
        data = _collect(name, labels[name], sources, function, empty)
        sources[name]["origin"] = getattr(client, "origin", "")
        return data

    if config.akamai.edge_dns:
        dns = collect(AKAMAI_DNS, lambda: akamai_dns.collect(client, config.akamai.zones), dns)
    properties = collect(PROPERTY, lambda: akamai_property.collect(client), properties)
    appsec = collect(APPSEC, lambda: akamai_appsec.collect(client, config.trusted), appsec)
    sources[APPSEC]["configurations"] = appsec.configurations
    return dns, properties, appsec


def _merge_dns(results, sources):
    """Combines the records of all DNS sources, and points out subdomains that none of them covers."""
    records = []
    for key, data, qualified in results:
        assign_ids(data.records, key, qualified)
        sources[key]["zones"] = data.zones
        records += data.records
    known = {zone["zone"] for _, data, _ in results for zone in data.zones}
    for record in records:
        if record.type == "NS" and record.name != record.zone and record.name not in known:
            _warn(
                sources[record.source_key],
                f"Subdomain '{record.name}' is delegated to {', '.join(record.values)}; "
                "its records are not in any configured DNS source.",
            )
    return records


def _warn(source, message):
    log.warning("%s: %s", source["label"], message)
    source["warnings"].append(message)


def run(config, now, client=None, resolver=None):
    resolver = resolver or Resolver(config.dns.resolvers, config.dns.timeout_seconds, config.dns.hosts)
    sources = {}
    firewalls = _read_firewalls(config, resolver, sources)
    akamai_records, properties, appsec = _read_akamai(config, client, sources)
    dns_results = [(AKAMAI_DNS, akamai_records, False)] if AKAMAI_DNS in sources else []
    for settings in config.dns_sources:
        data = _collect(
            settings.key,
            settings.label,
            sources,
            lambda settings=settings: DNS_TYPES[settings.type].collect(settings.options),
            DnsData(),
        )
        dns_results.append((settings.key, data, True))
    records = _merge_dns(dns_results, sources)

    log.info("Correlating results")
    available = {name: source["status"] == "ok" for name, source in sources.items()}
    correlator = Correlator(
        config,
        firewalls,
        records,
        properties,
        appsec,
        resolver,
        firewalls_complete=all(available[settings.key] for settings, _ in firewalls),
        appsec_complete=available[APPSEC],
    )
    assets = [to_record(asset, config) for asset in correlator.run()]
    known = {a["id"] for a in assets}
    for asset in assets:
        asset["related_assets"] = [i for i in asset["related_assets"] if i in known]

    evidence = {
        "firewall_rules": {r.id: r.to_evidence() for r in correlator.fw.rules},
        "nat_rules": {n.id: n.to_evidence() for n in correlator.fw.nat_rules},
        "firewall_services": {s.id: s.to_evidence() for s in correlator.fw.services},
        "dns_records": {r.id: r.to_evidence() for r in records},
        "akamai_properties": {p.id: p.to_evidence() for p in properties.properties},
        "akamai_waf": {p.id: p.to_evidence() for p in appsec.protections},
        "network_lists": {n.id: n.to_evidence() for n in appsec.network_lists.values()},
        "dns_lookups": {name: vars(r) for name, r in sorted(resolver.results().items())},
    }
    for settings, data in firewalls:
        any_excluded = False
        for rule in data.rules:
            excluded, everything = correlator.fw.excluded_destinations(rule)
            evidence["firewall_rules"][rule.id].update(
                excluded_destinations=excluded, all_destinations_excluded=everything
            )
            any_excluded = any_excluded or bool(excluded)
        for zone in sorted(data.unchecked_zones) if any_excluded else ():
            _warn(
                sources[settings.key],
                f"Private destinations of rules from zone '{zone}' were excluded, but the configuration does not show "
                "the zone's interface addresses, so tunnels or upstream NAT could not be ruled out.",
            )
    return {
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "generated_at": now,
        "complete": all(available.values()),
        "settings": {
            "trusted_public_ranges": config.trusted_public_ranges,
            "owned_public_ranges": config.owned_public_ranges,
            "akamai_origin_access_ranges": config.akamai.origin_access_ranges,
        },
        "sources": sources,
        "assets": assets,
        "evidence": evidence,
    }


def finish(report, changes, stale):
    """Adds the parts that depend on earlier runs, the reverse index and the summary."""
    report["assets"] += stale
    report["changes"] = changes
    evidence = report["evidence"]
    index = {}
    for record in report["assets"]:
        for references in record["evidence"].values():
            for reference in references:
                evidence_id = reference["id"] if isinstance(reference, dict) else reference
                index.setdefault(evidence_id, []).append(record["id"])
    for items in evidence.values():
        for evidence_id, item in items.items():
            if evidence_id in index:
                item["assets"] = index[evidence_id]
    rules = evidence["firewall_rules"].values()
    current = [r for r in report["assets"] if r["presence"] == "current"]
    statuses = Counter(r["status"] for r in current)
    report["summary"] = {
        "assets": len(current),
        "stale_assets": len(stale),
        "by_status": {s: statuses.get(s, 0) for s in STATUS_PRIORITY},
        "by_kind": dict(Counter(r["kind"] for r in current)),
        "matching_firewall_rules": sum(r["category"] in MATCHING and not r["all_destinations_excluded"] for r in rules),
        "rules_by_category": dict(Counter(r["category"] for r in rules)),
        "excluded_private_partner_rules": sorted(
            r["name"] for r in rules if r["category"] == policy.PRIVATE_PARTNER_ONLY
        ),
        "excluded_private_destination_rules": sorted(r["name"] for r in rules if r["excluded_destinations"]),
        "potentially_out_of_scope": statuses.get(RESTRICTED, 0),
        "needs_review": statuses.get(NEEDS_REVIEW, 0),
    }
    return report


def incomplete_sources(report):
    return {name for name, source in report["sources"].items() if source["status"] != "ok"}
