"""Runs the collectors, correlates their results and assembles the report data."""

import logging
from collections import Counter

from . import __version__
from .collectors import akamai_appsec, akamai_dns, akamai_property, paloalto
from .collectors.akamai_client import AkamaiError, create_client
from .collectors.paloalto import rules as fwrules
from .correlate import APPSEC, DNS, FIREWALL, NEEDS_REVIEW, PROPERTY, RESTRICTED, STATUS_PRIORITY, Correlator, to_record
from .resolver import Resolver

log = logging.getLogger(__name__)

SCHEMA_VERSION = 1
MATCHING = (fwrules.EXPOSED, fwrules.AKAMAI_ONLY, fwrules.UNCERTAIN)


def _collect(name, label, sources, function, empty, client_origin=None):
    """Runs one collector. A failure is recorded and leaves the other sources usable."""
    log.info("Reading %s", label)
    try:
        data = function()
    except (paloalto.FirewallConfigError, AkamaiError) as exc:
        log.error("%s: %s", label, exc)
        sources[name] = {"label": label, "status": "failed", "error": str(exc), "warnings": []}
        return empty
    except (KeyError, TypeError, AttributeError) as exc:
        log.exception("%s: unexpected data", label)
        sources[name] = {
            "label": label,
            "status": "failed",
            "warnings": [],
            "error": f"Unexpected data ({type(exc).__name__}: {exc})",
        }
        return empty
    sources[name] = {
        "label": label,
        "status": "partial" if getattr(data, "failed", False) else "ok",
        "warnings": data.warnings,
    }
    if client_origin:
        sources[name]["origin"] = client_origin
    for warning in data.warnings:
        log.warning("%s: %s", label, warning)
    return data


def run(config, now, client=None, resolver=None):
    resolver = resolver or Resolver(config.dns.resolvers, config.dns.timeout_seconds, config.dns.hosts)
    sources = {}

    firewall = _collect(
        FIREWALL, "Panorama configuration", sources, lambda: paloalto.collect(config, resolver), paloalto.FirewallData()
    )
    sources[FIREWALL].update(firewall.source)

    dns, properties, appsec = akamai_dns.DnsData(), akamai_property.PropertyData(), akamai_appsec.AppSecData()
    akamai = ((DNS, "Akamai Edge DNS"), (PROPERTY, "Akamai Property Manager"), (APPSEC, "Akamai Application Security"))
    if config.akamai.enabled:
        try:
            client = client or create_client(config.akamai)
        except AkamaiError as exc:
            log.error("Akamai: %s", exc)
            for name, label in akamai:
                sources[name] = {"label": label, "status": "failed", "error": str(exc), "warnings": []}
        else:
            origin = getattr(client, "origin", "")
            dns = _collect(*akamai[0], sources, lambda: akamai_dns.collect(client, config.akamai.zones), dns, origin)
            properties = _collect(*akamai[1], sources, lambda: akamai_property.collect(client), properties, origin)
            appsec = _collect(
                *akamai[2], sources, lambda: akamai_appsec.collect(client, config.trusted), appsec, origin
            )
            sources[DNS]["zones"] = dns.zones
            sources[APPSEC]["configurations"] = appsec.configurations
    else:
        for name, label in akamai:
            sources[name] = {"label": label, "status": "disabled", "warnings": []}

    log.info("Correlating results")
    available = {name: source["status"] == "ok" for name, source in sources.items()}
    correlator = Correlator(config, firewall, dns, properties, appsec, resolver, available)
    assets = correlator.run()
    records = [to_record(asset, config) for asset in assets]
    known = {r["id"] for r in records}
    for record in records:
        record["related_assets"] = [i for i in record["related_assets"] if i in known]

    evidence = {
        "firewall_rules": {r.id: r.to_evidence() for r in firewall.rules},
        "nat_rules": {n.id: n.to_evidence() for n in firewall.nat_rules},
        "firewall_services": {s.id: s.to_evidence() for s in firewall.device_services},
        "dns_records": {r.id: r.to_evidence() for r in dns.records},
        "akamai_properties": {p.id: p.to_evidence() for p in properties.properties},
        "akamai_waf": {p.id: p.to_evidence() for p in appsec.protections},
        "network_lists": {n.id: n.to_evidence() for n in appsec.network_lists.values()},
        "dns_lookups": {name: vars(r) for name, r in sorted(resolver.results().items())},
    }
    any_excluded = False
    for rule in firewall.rules:
        excluded, everything = correlator.fw.excluded_destinations(rule)
        evidence["firewall_rules"][rule.id].update(excluded_destinations=excluded, all_destinations_excluded=everything)
        any_excluded = any_excluded or bool(excluded)
    if any_excluded:
        for zone in sorted(firewall.unchecked_zones):
            message = (
                f"Private destinations of rules from zone '{zone}' were excluded, but the templates do not show "
                "the zone's interface addresses, so tunnels or upstream NAT could not be ruled out."
            )
            log.warning("Panorama configuration: %s", message)
            sources[FIREWALL]["warnings"].append(message)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "generated_at": now,
        "complete": all(available.values()),
        "settings": {
            "external_zones": config.firewall.external_zones,
            "partner_zones": config.firewall.partner_zones,
            "exclude_private_partner_sources": config.firewall.exclude_private_partner_sources,
            "exclude_private_external_destinations": config.firewall.exclude_private_external_destinations,
            "ancestor_objects_take_precedence": config.firewall.ancestor_objects_take_precedence,
            "trusted_public_ranges": config.trusted_public_ranges,
            "owned_public_ranges": config.owned_public_ranges,
            "akamai_origin_access_ranges": config.akamai.origin_access_ranges,
        },
        "sources": sources,
        "assets": records,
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
            r["name"] for r in rules if r["category"] == fwrules.PRIVATE_PARTNER_ONLY
        ),
        "excluded_private_destination_rules": sorted(r["name"] for r in rules if r["excluded_destinations"]),
        "potentially_out_of_scope": statuses.get(RESTRICTED, 0),
        "needs_review": statuses.get(NEEDS_REVIEW, 0),
    }
    return report


def incomplete_sources(report):
    return {name for name, source in report["sources"].items() if source["status"] != "ok"}
