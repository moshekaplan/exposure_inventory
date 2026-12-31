"""Builds the asset inventory by joining firewall, DNS and Akamai evidence."""

from fnmatch import fnmatchcase

from . import firewallview as fw
from .collectors import akamai_appsec as waf
from .collectors.akamai_dns import HOST_TYPES
from .collectors.paloalto import rules as fwrules
from .collectors.paloalto.objects import chain_to_list
from .dnsview import DnsView
from .netset import NOT_INTERNET_ROUTABLE, IntervalIndex, IPSet

EXPOSED_DIRECT = "exposed_direct"
EXPOSED_VIA_AKAMAI = "exposed_via_akamai"
RESTRICTED = "restricted"
NO_EXPOSURE = "no_exposure_found"
NEEDS_REVIEW = "needs_review"
STATUS_PRIORITY = [EXPOSED_DIRECT, EXPOSED_VIA_AKAMAI, NEEDS_REVIEW, RESTRICTED, NO_EXPOSURE]

FIREWALL = "firewall"
DNS = "akamai_dns"
PROPERTY = "akamai_property"
APPSEC = "akamai_appsec"


class Asset:
    def __init__(self, kind, name, addresses=IPSet()):
        self.id = f"{kind}:{name}"
        self.kind = kind
        self.name = name
        self.addresses = addresses
        self.sources = set()
        self.roles = set()
        self.paths = []
        self.rules = {}
        self.services = {}
        self.nats = {}
        self.internal = set()
        self.records = {}
        self.properties = {}
        self.protections = {}
        self.related = set()
        self.tags = set()
        self.dns_chain = []

    def path(self, status, route, reason):
        item = {"status": status, "route": route, "reason": reason}
        if item not in self.paths:
            self.paths.append(item)

    def add_match(self, match):
        if match.rule:
            entry = self.rules.setdefault(match.rule.id, (match, []))
            entry[1].extend(c for c in match.chains if c not in entry[1])
        if match.service:
            self.services[match.service.id] = match.service

    @property
    def status(self):
        return min((p["status"] for p in self.paths), key=STATUS_PRIORITY.index, default=NO_EXPOSURE)


class Correlator:
    def __init__(self, config, firewall, dns, properties, appsec, resolver, available):
        self.config = config
        self.available = available
        self.fw = fw.FirewallView(firewall, config, available[FIREWALL])
        self.dns_data, self.property_data, self.appsec = dns, properties, appsec
        self.dns = DnsView(dns.by_name(), resolver)
        self.assets = {}
        self._by_host, self._wildcard_hosts = {}, []
        for prop in properties.properties:
            for host in prop.hostnames:
                if "*" in host:
                    self._wildcard_hosts.append((host, prop))
                self._by_host.setdefault(host, []).append(prop)
        self._fronts = []
        self._front_index = IntervalIndex([])

    def run(self):
        names = self._host_names()
        origins = {o["hostname"] for p in self.property_data.properties for o in p.origins if o["hostname"]}
        self.dns.prefetch(set(names) | origins)
        self._index_origins()

        for name, sources in sorted(names.items()):
            self._host(name, sources)
        for origin in sorted(origins):
            asset = self.assets.get(f"host:{origin}") or self._host(origin, {PROPERTY})
            asset.roles.add("Akamai origin")
        self._rule_destinations()
        self._nat_destinations()
        self._device_services()
        self._link_addresses()
        return sorted(self.assets.values(), key=lambda a: (STATUS_PRIORITY.index(a.status), a.kind, a.name))

    # Hostnames

    def _host_names(self):
        names = {}
        for record in self.dns_data.records:
            # Names such as _dmarc or _acme-challenge hold settings, not systems.
            if record.type in HOST_TYPES and not any(label.startswith("_") for label in record.name.split(".")):
                names.setdefault(record.name, set()).add(DNS)
        for prop in self.property_data.properties:
            for host in prop.hostnames:
                names.setdefault(host, set()).add(PROPERTY)
        for protection in self.appsec.protections:
            names.setdefault(protection.hostname, set()).add(APPSEC)
        for rule in self.fw.rules:
            if rule.category in (fwrules.PRIVATE_ONLY, fwrules.PRIVATE_PARTNER_ONLY) or rule.destination.negated:
                continue
            for leaf in rule.destination.leaves:
                if leaf.kind == "fqdn" and not self.fw.is_unroutable(rule, leaf.addresses):
                    names.setdefault(leaf.value, set()).add(FIREWALL)
        return names

    def _properties_for(self, host):
        return self._by_host.get(host) or [p for pattern, p in self._wildcard_hosts if fnmatchcase(host, pattern)]

    def _index_origins(self):
        """Remembers which Akamai hostnames use which origin addresses."""
        for prop in self.property_data.properties:
            for origin in prop.origins:
                if origin["hostname"]:
                    addresses = self.dns.lookup(origin["hostname"]).address_set
                    if addresses:
                        self._fronts.append((addresses, prop))
        self._front_index = IntervalIndex(self._fronts)

    def _waf(self, host):
        """Returns (state, reasons, protections) for a hostname, taking the least restrictive."""
        protections = self.appsec.for_host(host)
        if protections:
            state = max((p.state for p in protections), key=waf.SEVERITY.get)
            reasons = [r for p in protections if p.state == state for r in p.reasons]
        elif not self.available[APPSEC]:
            state, reasons = waf.REVIEW, ["Akamai security configurations are not completely available"]
        else:
            state, reasons = waf.OPEN, ["No Akamai security configuration covers this hostname"]
        if state == waf.OPEN:
            limited = [p for p in self._properties_for(host) if p.ip_conditions]
            if limited:
                state = waf.REVIEW
                reasons = reasons + [
                    f"Property '{p.name}' has access rules based on client addresses; check them manually"
                    for p in limited
                ]
        return state, reasons, protections

    def _host(self, name, sources):
        view = self.dns.lookup(name)
        asset = Asset("host", name, view.address_set)
        asset.sources |= sources
        asset.dns_chain = view.chain
        asset.records = {r.id: r for r in view.records}
        if view.records:
            asset.sources.add(DNS)
        self.assets[asset.id] = asset
        if "*" in name:
            asset.roles.add("wildcard")

        properties = self._properties_for(name)
        protections = self.appsec.for_host(name)
        on_akamai = view.edge or bool(properties) or bool(protections)
        for address in view.addresses:
            self._direct(asset, IPSet.parse(address), address)
        if on_akamai:
            self._akamai(asset, view, properties)
        if view.problem and not on_akamai:
            asset.path(NEEDS_REVIEW, "dns", view.problem)
        return asset

    def _add_nat(self, asset, addresses):
        for nat in self.fw.nat_for(addresses):
            asset.nats[nat.id] = nat
            asset.internal.update(nat.translate(addresses & nat.original))

    def _direct(self, asset, addresses, label):
        """Judges the route from outside straight to an address."""
        route = f"direct to {label}"
        if not self.available[FIREWALL]:
            asset.path(NEEDS_REVIEW, route, "Firewall configuration is not available")
            return fw.REVIEW
        matches = self.fw.matches(addresses)
        for match in matches:
            asset.add_match(match)
        self._add_nat(asset, addresses)
        state = fw.worst(m.state for m in matches)
        reasons = [m.reason for m in matches if m.state == state]
        if state == fw.EXPOSED:
            for reason in reasons:
                asset.path(EXPOSED_DIRECT, route, reason)
        elif state == fw.REVIEW:
            for reason in reasons:
                asset.path(NEEDS_REVIEW, route, reason)
        elif state == fw.AKAMAI:
            self._akamai_only(asset, addresses, route, reasons)
        elif state == fw.TRUSTED:
            for reason in reasons:
                asset.path(RESTRICTED, route, reason)
        elif state in (fw.PRIVATE, fw.UNROUTABLE):
            for reason in reasons:
                asset.path(NO_EXPOSURE, route, reason)
        elif addresses.issubset(NOT_INTERNET_ROUTABLE):
            asset.path(NO_EXPOSURE, route, "Private address that the internet cannot reach")
        elif addresses.overlaps(self.fw.behind):
            asset.path(NO_EXPOSURE, route, "No firewall rule allows outside access to this address")
        else:
            asset.roles.add("hosted elsewhere")
            asset.path(
                EXPOSED_DIRECT,
                route,
                "Public address that no firewall rule covers; presumed hosted elsewhere and reachable",
            )
            return "elsewhere"
        return state

    def _akamai_only(self, asset, addresses, route, reasons):
        """The firewall admits only Akamai, so exposure depends on the hostnames Akamai serves."""
        fronts = {p.id: p for p in self._front_index.overlapping(addresses)}
        hosts = sorted({h for p in fronts.values() for h in p.hostnames})
        if not hosts:
            asset.path(NEEDS_REVIEW, route, f"{reasons[0]}, but no Akamai hostname using this address was found")
        for host in hosts:
            state, _, _ = self._waf(host)
            status = {waf.OPEN: EXPOSED_VIA_AKAMAI, waf.REVIEW: NEEDS_REVIEW, waf.RESTRICTED: RESTRICTED}[state]
            asset.path(status, f"through Akamai as {host}", f"{reasons[0]}; Akamai access for {host} is {state}")

    def _akamai(self, asset, view, properties):
        name = asset.name
        state, reasons, protections = self._waf(name)
        asset.protections = {p.id: p for p in protections}
        asset.properties = {p.id: p for p in properties}
        if not view.edge:
            asset.roles.add("DNS does not point to Akamai")

        bypass, unknown = self._origins(asset, properties)
        for reason in bypass:
            asset.path(EXPOSED_DIRECT, "around Akamai to the origin", reason)
        if state == waf.OPEN:
            for reason in reasons:
                asset.path(EXPOSED_VIA_AKAMAI, "through Akamai", reason)
        elif state == waf.REVIEW:
            for reason in reasons:
                asset.path(NEEDS_REVIEW, "through Akamai", reason)
        else:
            for reason in reasons:
                asset.path(RESTRICTED, "through Akamai", reason)
            for reason in unknown:
                asset.path(NEEDS_REVIEW, "around Akamai to the origin", reason)

    def _origins(self, asset, properties):
        """Finds origins reachable without Akamai, and origins where that cannot be ruled out."""
        bypass, unknown = [], []
        if not properties:
            unknown.append("The origin is unknown because no active Akamai property was found")
        for prop in properties:
            unknown += [f"Property '{prop.name}': {problem}" for problem in prop.problems]
            if not prop.origins:
                unknown.append(f"Property '{prop.name}' defines no origin")
            for origin in prop.origins:
                host = origin["hostname"]
                if origin["unresolved"]:
                    unknown.append(f"Origin '{origin['unresolved']}' in property '{prop.name}' depends on a variable")
                if not host:
                    continue
                if host != asset.name:
                    asset.related.add(f"host:{host}")
                view = self.dns.lookup(host)
                for record in view.records:
                    asset.records[record.id] = record
                if not view.addresses:
                    unknown.append(
                        f"Origin '{host}' has no known address" + (f": {view.problem}" if view.problem else "")
                    )
                for address in view.addresses:
                    self._origin_address(asset, host, address, bypass, unknown)
        return list(dict.fromkeys(bypass)), list(dict.fromkeys(unknown))

    def _origin_address(self, asset, host, address, bypass, unknown):
        addresses, label = IPSet.parse(address), f"Origin {host} ({address})"
        if not self.available[FIREWALL]:
            unknown.append(f"{label}: firewall configuration is not available")
            return
        matches = self.fw.matches(addresses)
        for match in matches:
            asset.add_match(match)
        self._add_nat(asset, addresses)
        state = fw.worst(m.state for m in matches)
        if state == fw.EXPOSED:
            bypass += [f"{label}: {m.reason}" for m in matches if m.state == state]
        elif state == fw.REVIEW:
            unknown += [f"{label}: {m.reason}" for m in matches if m.state == state]
        elif state in (fw.PRIVATE, fw.UNROUTABLE, fw.NONE):
            where = (
                "no firewall rule was found that lets Akamai reach it"
                if addresses.overlaps(self.fw.behind) or addresses.issubset(NOT_INTERNET_ROUTABLE)
                else "it is not behind this firewall, so direct access cannot be ruled out"
            )
            unknown.append(f"{label}: {where}")

    # Addresses

    def _address_asset(self, addresses, sources):
        name = ", ".join(addresses.to_strings())
        asset = self.assets.get(f"address:{name}")
        if asset is None:
            asset = Asset("address", name, addresses)
            self.assets[asset.id] = asset
            self._direct(asset, addresses, name)
        asset.sources |= sources
        return asset

    def _rule_destinations(self):
        for rule in self.fw.rules:
            if rule.category in (fwrules.PRIVATE_ONLY, fwrules.PRIVATE_PARTNER_ONLY):
                continue
            if rule.destination.is_broad:
                self._broad(rule)
            for leaf in rule.destination.leaves if not rule.destination.negated else ():
                if leaf.kind == "fqdn":
                    if f"host:{leaf.value}" not in self.assets:
                        continue
                    self._fqdn_destination(rule, leaf)
                    groups = [IPSet.parse(a) for a in leaf.addresses.to_strings()]
                elif self.fw.is_broad(leaf.addresses):
                    groups = []
                else:
                    groups = [leaf.addresses] if leaf.addresses else []
                for addresses in groups:
                    if self.fw.is_unroutable(rule, addresses):
                        continue
                    self._address_asset(addresses, {FIREWALL}).tags.update(leaf.tags)
                if leaf.unresolved and leaf.kind != "fqdn":
                    self._rule_only(
                        "unresolved",
                        f"{leaf.value} ({leaf.kind})",
                        rule,
                        (leaf.chain,),
                        f"Destination is unknown: {leaf.unresolved}",
                        review=True,
                    )

    def _fqdn_destination(self, rule, leaf):
        """The firewall's view of a name can differ from the zone data, so judge both."""
        asset = self.assets[f"host:{leaf.value}"]
        asset.sources.add(FIREWALL)
        asset.tags.update(leaf.tags)
        state, reason = self.fw.rule_state(rule, leaf.addresses)
        asset.add_match(fw.Match(state, reason, rule=rule, chains=(leaf.chain,)))
        if leaf.unresolved:
            asset.path(NEEDS_REVIEW, "direct", f"{reason}, but its destination {leaf.value} does not resolve")
        elif not self.dns.lookup(leaf.value).edge:
            for address in leaf.addresses.to_strings():
                self._direct(asset, IPSet.parse(address), address)

    def _broad(self, rule):
        zones = ", ".join(rule.to_zones) or "any"
        name = f"Any address in zone {zones}"
        if rule.destination.negated:
            name += f" except {', '.join(rule.destination.names)}"
        self._rule_only("broad", name, rule, tuple(leaf.chain for leaf in rule.destination.leaves), "")

    def _rule_only(self, kind, name, rule, chains, detail, review=False):
        """Assets known only from a rule, without specific addresses."""
        asset = self.assets.setdefault(f"{kind}:{name}", Asset(kind, name))
        asset.sources.add(FIREWALL)
        state, reason = self.fw.rule_state(rule)
        asset.add_match(fw.Match(state, reason, rule=rule, chains=chains))
        if state == fw.TRUSTED:
            status = RESTRICTED
        elif state == fw.EXPOSED and not review:
            status = EXPOSED_DIRECT
        else:
            status = NEEDS_REVIEW
        asset.path(status, "direct", f"{reason}. {detail}" if detail else reason)

    def _nat_destinations(self):
        """Adds individually published addresses that rules cover only through a range or 'any'."""
        for nat in self.fw.nat_rules:
            if not nat.original or self.fw.is_broad(nat.original):
                continue
            if fw.worst(m.state for m in self.fw.matches(nat.original)) not in (fw.UNROUTABLE, fw.NONE):
                self._address_asset(nat.original, {FIREWALL})

    def _device_services(self):
        for service in self.fw.services:
            where = ", ".join(service.addresses.to_strings()) or service.interface
            asset = Asset("firewall_service", f"{service.service} '{service.name}' on {where}", service.addresses)
            self.assets[asset.id] = asset
            asset.sources.add(FIREWALL)
            state, reason = self.fw.service_state(service)
            asset.add_match(fw.Match(state, reason, service=service))
            asset.path(EXPOSED_DIRECT if state == fw.EXPOSED else RESTRICTED, "direct", reason)

    def _link_addresses(self):
        """Connects hostnames and addresses, and shares the DNS and Akamai evidence between them."""
        hosts = [a for a in self.assets.values() if a.kind == "host"]
        host_index = IntervalIndex([(h.addresses, h) for h in hosts])
        for asset in list(self.assets.values()):
            if asset.kind not in ("address", "firewall_service") or not asset.addresses:
                continue
            for host in host_index.overlapping(asset.addresses):
                asset.related.add(host.id)
                host.related.add(asset.id)
                asset.records.update(host.records)
                host.tags |= asset.tags
            for prop in self._front_index.overlapping(asset.addresses):
                asset.properties[prop.id] = prop
                for name in prop.hostnames:
                    host = self.assets.get(f"host:{name}")
                    if host:
                        asset.related.add(host.id)
                        host.related.add(asset.id)
                        asset.protections.update(host.protections)
        for asset in hosts:
            for other in asset.related:
                if other in self.assets:
                    self.assets[other].related.add(asset.id)


def _override(asset, overrides):
    for entry in overrides:
        pattern = entry["match"].strip().lower()
        if fnmatchcase(asset.name.lower(), pattern):
            return entry
        try:
            wanted = IPSet.parse(pattern)
        except ValueError:
            continue
        if asset.addresses and asset.addresses.issubset(wanted):
            return entry
    return {}


def to_record(asset, config):
    """The JSON form of an asset. Evidence is referenced by ID."""
    override = _override(asset, config.overrides)
    lists = sorted({i for p in asset.protections.values() for i in p.network_lists})
    status = asset.status
    return {
        "id": asset.id,
        "kind": asset.kind,
        "name": asset.name,
        "status": status,
        "potentially_out_of_scope": status == RESTRICTED,
        "addresses": asset.addresses.to_strings(),
        "internal_systems": sorted(asset.internal),
        "owner": override.get("owner", ""),
        "notes": override.get("notes", ""),
        "roles": sorted(asset.roles),
        "tags": sorted(asset.tags),
        "discovered_by": sorted(asset.sources),
        "reasons": [p["reason"] for p in asset.paths if p["status"] == status],
        "paths": sorted(asset.paths, key=lambda p: STATUS_PRIORITY.index(p["status"])),
        "dns_chain": asset.dns_chain,
        "related_assets": sorted(asset.related - {asset.id}),
        "evidence": {
            "firewall_rules": [
                {"id": rule_id, "effect": match.state, "matched_through": [chain_to_list(c) for c in chains]}
                for rule_id, (match, chains) in asset.rules.items()
            ],
            "nat_rules": sorted(asset.nats),
            "firewall_services": sorted(asset.services),
            "dns_records": sorted(asset.records),
            "akamai_properties": sorted(asset.properties),
            "akamai_waf": sorted(asset.protections),
            "network_lists": lists,
        },
    }
