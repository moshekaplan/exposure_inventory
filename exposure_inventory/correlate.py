"""Builds the asset inventory by joining firewall, DNS and Akamai evidence."""

from fnmatch import fnmatchcase

from . import firewallview as fw
from .collectors import akamai_appsec as waf
from .collectors import akamai_redirect
from .dnsview import DnsView
from .models import ANY, HOST_TYPES, chain_to_list
from .netset import NOT_INTERNET_ROUTABLE, IntervalIndex, IPSet
from .policy import PRIVATE_ONLY, PRIVATE_PARTNER_ONLY, TRUSTED_ONLY

EXPOSED_DIRECT = "exposed_direct"
EXPOSED_VIA_AKAMAI = "exposed_via_akamai"
RESTRICTED = "restricted"
NO_EXPOSURE = "no_exposure_found"
NEEDS_REVIEW = "needs_review"
STATUS_PRIORITY = [EXPOSED_DIRECT, EXPOSED_VIA_AKAMAI, NEEDS_REVIEW, RESTRICTED, NO_EXPOSURE]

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
        self.service_states = {}
        self.nats = {}
        self.internal = set()
        self.records = {}
        self.properties = {}
        self.protections = {}
        self.related = set()
        self.tags = set()
        self.dns_chain = []
        self.has_wider_parts = False
        self.grouped = []

    def path(self, status, route, reason):
        item = {"status": status, "route": route, "reason": reason}
        if item not in self.paths:
            self.paths.append(item)

    def add_match(self, match):
        if match.rule:
            known, chains = self.rules.get(match.rule.id, (match, []))
            chains.extend(c for c in match.chains if c not in chains)
            # A rule can matter for one address of a host but not for another, so keep the worst.
            worst = match if fw.worst((match.state, known.state)) == match.state else known
            self.rules[match.rule.id] = (worst, chains)
        if match.service:
            self.services[match.service.id] = match.service
            self.service_states[match.service.id] = match.state

    @property
    def status(self):
        return min((p["status"] for p in self.paths), key=STATUS_PRIORITY.index, default=NO_EXPOSURE)


class Correlator:
    def __init__(
        self,
        config,
        firewalls,
        records,
        properties,
        appsec,
        resolver,
        firewalls_complete,
        appsec_complete,
        ignored_rules=frozenset(),
    ):
        # An unreadable firewall may publish addresses outside the configured ranges, so then keep everything.
        own_only = config.exclude_external_systems and bool(config.owned_public_ranges) and firewalls_complete
        self.fw = fw.FirewallView(firewalls, config, ignored_rules, own_only)
        self.excluded_hosts = {}
        self.excluded_redirects = {}
        self._trusted, self._check_redirects = config.trusted, config.akamai.exclude_redirecting_sites
        self._own_by_rule = set()
        self._rules = [rule for rule in self.fw.rules if rule.id not in ignored_rules]
        self._firewalls_complete = firewalls_complete
        self._appsec_complete = appsec_complete
        self._records, self.property_data, self.appsec = records, properties, appsec
        by_name = {}
        for record in records:
            by_name.setdefault(record.name, []).append(record)
        self.dns = DnsView(by_name, resolver)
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
        for record in self._records:
            # Names such as _dmarc or _acme-challenge hold settings, not systems.
            if record.type in HOST_TYPES and not any(label.startswith("_") for label in record.name.split(".")):
                names.setdefault(record.name, set()).add(record.source_key)
        for prop in self.property_data.properties:
            for host in prop.hostnames:
                names.setdefault(host, set()).add(PROPERTY)
        for protection in self.appsec.protections:
            names.setdefault(protection.hostname, set()).add(APPSEC)
        for rule in self._rules:
            if rule.category in (PRIVATE_ONLY, PRIVATE_PARTNER_ONLY) or rule.destination.negated:
                continue
            for leaf in rule.destination.leaves:
                if leaf.kind != "fqdn" or self._is_irrelevant(rule, leaf):
                    continue
                if not self.fw.is_unroutable(rule, leaf.addresses):
                    if leaf.addresses:
                        self._own_by_rule.add(leaf.value)
                    names.setdefault(leaf.value, set()).add(rule.source_key)
        return names

    def _is_irrelevant(self, rule, leaf):
        """True for systems of others, and for unknown destinations that only trusted sources can reach."""
        unknown = leaf.unresolved and not leaf.addresses
        return self.fw.is_external(rule, leaf) or (rule.category == TRUSTED_ONLY and unknown)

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

    def _redirect(self, host):
        """The redirect that is all outsiders get from this hostname, or None."""
        properties = self._properties_for(host) if self._check_redirects else []
        found = [akamai_redirect.forced(*self._redirect_input(p, host)) for p in properties]
        return {**found[0], "property": properties[0].id} if found and all(found) else None

    def _redirect_input(self, prop, host):
        return prop.redirect_steps, prop.variables, host, self._trusted, prop.list_addresses

    def _waf(self, host):
        """Returns (state, reasons, protections) for a hostname, taking the least restrictive."""
        protections = self.appsec.for_host(host)
        redirect = self._redirect(host)
        if redirect:
            reason = f"Akamai redirects {redirect['audience']} to {redirect['destination']} (rule '{redirect['rule']}')"
            return waf.RESTRICTED, [reason], protections
        if protections:
            state = max((p.state for p in protections), key=waf.SEVERITY.get)
            reasons = [r for p in protections if p.state == state for r in p.reasons]
        elif not self._appsec_complete:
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
        if state != waf.RESTRICTED and self._check_redirects:
            for prop in self._properties_for(host):
                reasons = reasons + [
                    f"Property '{prop.name}' has a redirect with an advanced match that is not understood: {problem}"
                    for problem in akamai_redirect.not_understood(*self._redirect_input(prop, host))
                ]
                extra = akamai_redirect.also_admitted(*self._redirect_input(prop, host))
                if extra:
                    listed = extra.to_strings()
                    reasons = reasons + [
                        f"Property '{prop.name}' redirects most visitors, but its access rules list addresses outside "
                        f"the trusted range: {', '.join(listed[:10])}{', ...' if len(listed) > 10 else ''}. "
                        "If you trust them, add them to trusted_public_ranges"
                    ]
        return state, reasons, protections

    def _host(self, name, sources):
        view = self.dns.lookup(name)
        asset = Asset("host", name, view.address_set)
        asset.sources |= sources | {r.source_key for r in view.records}
        asset.dns_chain = view.chain
        asset.records = {r.id: r for r in view.records}
        if "*" in name:
            asset.roles.add("wildcard")

        properties = self._properties_for(name)
        protections = self.appsec.for_host(name)
        on_akamai = view.edge or bool(properties) or bool(protections)
        own = [address for address in view.addresses if self.fw.is_own(IPSet.parse(address))]
        if view.addresses and not own and not on_akamai and name not in self._own_by_rule:
            self.excluded_hosts[name] = asset
            return asset
        self.assets[asset.id] = asset
        if len(own) < len(view.addresses):
            asset.roles.add("also points outside your ranges" if own else "points outside your ranges")
        # Behind Akamai, an outside address still matters, because it can bypass the restrictions there.
        for address in view.addresses if on_akamai else own:
            self._direct(asset, IPSet.parse(address), address)
        if on_akamai:
            self._akamai(asset, view, properties)
            redirect = self._redirect(name)
            # If trusted visitors do get the site, an origin that is open to others still matters.
            harmless = redirect and (redirect["audience"] == akamai_redirect.EVERYONE or asset.status == RESTRICTED)
            if harmless and view.edge and name not in self._own_by_rule:
                self.excluded_redirects[name] = (asset, redirect)
                del self.assets[asset.id]
                return asset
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
        found = self.fw.matches(addresses)
        # What applies to a part of a range is reported for that part, not for the whole range.
        matches = [m for m in found if not m.partial]
        for match in matches:
            asset.add_match(match)
        self._add_nat(asset, addresses)
        state = fw.worst(m.state for m in matches)
        if fw.PRIORITY.index(fw.worst(m.state for m in found)) < fw.PRIORITY.index(state):
            asset.has_wider_parts = True
            asset.roles.add("parts of this range have wider access and are listed separately")
        reasons = [m.reason for m in matches if m.state == state]
        if state == fw.EXPOSED:
            for reason in reasons:
                asset.path(EXPOSED_DIRECT, route, reason)
        elif not self._firewalls_complete:
            # A missing firewall can only add access, so nothing less than "exposed" is certain.
            asset.path(NEEDS_REVIEW, route, "Firewall configuration is not completely available")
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
        elif self.fw.only_suppressed(addresses):
            asset.path(NO_EXPOSURE, route, "Only suppressed firewall rules cover this address")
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
        if any(r["behavior"] == "edgeRedirector" and r["enabled"] for p in properties for r in p.redirect_steps):
            asset.roles.add("uses an Edge Redirector policy, which is not checked")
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
        matches = self.fw.matches(addresses)
        for match in matches:
            asset.add_match(match)
        self._add_nat(asset, addresses)
        state = fw.worst(m.state for m in matches)
        if state == fw.EXPOSED:
            bypass += [f"{label}: {m.reason}" for m in matches if m.state == state]
        elif not self._firewalls_complete:
            unknown.append(f"{label}: firewall configuration is not completely available")
        elif state == fw.REVIEW:
            unknown += [f"{label}: {m.reason}" for m in matches if m.state == state]
        elif state in (fw.PRIVATE, fw.UNROUTABLE, fw.NONE) and not self.fw.only_suppressed(addresses):
            where = (
                "no firewall rule was found that lets Akamai reach it"
                if addresses.overlaps(self.fw.behind) or addresses.issubset(NOT_INTERNET_ROUTABLE)
                else "it is not behind this firewall, so direct access cannot be ruled out"
            )
            unknown.append(f"{label}: {where}")

    # Addresses

    def _address_asset(self, addresses, source):
        name = ", ".join(addresses.to_strings())
        asset = self.assets.get(f"address:{name}")
        if asset is None:
            asset = Asset("address", name, addresses)
            self.assets[asset.id] = asset
            self._direct(asset, addresses, name)
        asset.sources.add(source)
        return asset

    def _rule_destinations(self):
        for rule in self._rules:
            if rule.category in (PRIVATE_ONLY, PRIVATE_PARTNER_ONLY):
                continue
            if rule.destination.is_broad and not self.fw.is_external_broad(rule):
                self._broad(rule)
            for leaf in rule.destination.leaves if not rule.destination.negated else ():
                if self._is_irrelevant(rule, leaf):
                    continue
                if leaf.kind == "fqdn":
                    if f"host:{leaf.value}" in self.assets:
                        self._fqdn_destination(rule, leaf)
                    groups = [IPSet.parse(a) for a in leaf.addresses.to_strings()]
                elif leaf.addresses.covers_a_whole_family():
                    groups = []
                else:
                    groups = [leaf.addresses] if leaf.addresses else []
                for addresses in map(self.fw.own_part, groups):
                    if not addresses or self.fw.is_unroutable(rule, addresses):
                        continue
                    self._address_asset(addresses, rule.source_key).tags.update(leaf.tags)
                if leaf.unresolved and leaf.kind != "fqdn":
                    self._rule_only(
                        "unresolved",
                        f"{leaf.value} ({leaf.kind}){self.fw.suffix(rule)}",
                        rule,
                        (leaf.chain,),
                        f"Destination is unknown: {leaf.unresolved}",
                        review=True,
                    )

    def _fqdn_destination(self, rule, leaf):
        """The firewall's view of a name can differ from the zone data, so judge both."""
        asset = self.assets[f"host:{leaf.value}"]
        asset.sources.add(rule.source_key)
        asset.tags.update(leaf.tags)
        asset.addresses = asset.addresses | self.fw.own_part(leaf.addresses)
        state, reason = self.fw.rule_state(rule, leaf.addresses)
        asset.add_match(fw.Match(state, reason, rule=rule, chains=(leaf.chain,)))
        if leaf.unresolved:
            asset.path(NEEDS_REVIEW, "direct", f"{reason}, but its destination {leaf.value} does not resolve")
        elif not self.dns.lookup(leaf.value).edge:
            for address in leaf.addresses.to_strings():
                if self.fw.is_own(IPSet.parse(address)):
                    self._direct(asset, IPSet.parse(address), address)

    def _broad(self, rule):
        zones = ", ".join(rule.to_zones) or "any"
        name = f"Any address in zone {zones}{self.fw.suffix(rule)}"
        if rule.destination.negated:
            name += f" except {', '.join(rule.destination.names)}"
        self._rule_only("broad", name, rule, tuple(leaf.chain for leaf in rule.destination.leaves), "")

    def _rule_only(self, kind, name, rule, chains, detail, review=False):
        """Assets known only from a rule, without specific addresses."""
        asset = self.assets.setdefault(f"{kind}:{name}", Asset(kind, name))
        asset.sources.add(rule.source_key)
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
        """Adds published addresses that rules cover only through a range or 'any', limited to what the rules allow."""
        for nat in self.fw.nat_rules:
            if not nat.original or nat.original.covers_a_whole_family() or not self.fw.is_own(nat.original):
                continue
            pieces = {}
            for match in self.fw.matches(nat.original):
                if match.rule and match.state != fw.UNROUTABLE:
                    for part in self.fw.covered_parts(match.rule, nat.original):
                        pieces[part] = None
            for part in filter(None, map(self.fw.own_part, pieces)):
                self._address_asset(part, nat.source_key)

    def _device_services(self):
        for service in self.fw.services:
            where = ", ".join(service.addresses.to_strings()) or service.interface
            name = f"{service.service} '{service.name}' on {where}{self.fw.suffix(service)}"
            asset = Asset("firewall_service", name, service.addresses)
            self.assets[asset.id] = asset
            asset.sources.add(service.source_key)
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
        ranges = [a for a in self.assets.values() if a.kind == "address"]
        range_index = IntervalIndex([(a.addresses, a) for a in ranges])
        for asset in ranges:
            if asset.has_wider_parts:
                for part in range_index.overlapping(asset.addresses):
                    asset.related.add(part.id)
                    part.related.add(asset.id)
        for asset in hosts:
            for other in asset.related:
                if other in self.assets:
                    self.assets[other].related.add(asset.id)


def exposed_services(asset):
    """What outsiders can use, according to the rules that let them in or may do so."""
    if asset.status in (RESTRICTED, NO_EXPOSURE):
        return []  # For example, the firewall admits Akamai, but Akamai admits only the trusted range.
    result = {}

    def add(effect, applications, ports, found_in):
        text = "any application" if ANY in applications else ", ".join(applications)
        if ports:
            text += f" on {', '.join(ports)}"
        item = {"effect": effect, "text": text, "applications": applications, "ports": ports, "found_in": []}
        result.setdefault((effect, text), item)["found_in"].append(found_in)

    for match, _ in asset.rules.values():
        if match.state in (fw.EXPOSED, fw.AKAMAI, fw.REVIEW):
            rule = match.rule
            applications = rule.expanded_applications or rule.applications
            add(match.state, applications, rule.exposed_ports, f"Rule '{rule.name}'")
    for service in asset.services.values():
        if asset.service_states[service.id] == fw.EXPOSED:
            add(fw.EXPOSED, [service.service], [], f"{service.service} '{service.name}'")
    return sorted(result.values(), key=lambda s: (fw.PRIORITY.index(s["effect"]), s["text"]))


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
    overrides = (_override(a, config.overrides) for a in [asset, *asset.grouped])
    override = next(filter(None, overrides), {})
    lists = sorted({i for p in [*asset.protections.values(), *asset.properties.values()] for i in p.network_lists})
    status = asset.status
    return {
        "id": asset.id,
        "kind": asset.kind,
        "name": asset.name,
        "status": status,
        "potentially_out_of_scope": status == RESTRICTED and not asset.has_wider_parts,
        "addresses": asset.addresses.to_strings(),
        "grouped": sorted({a.id for a in asset.grouped}),
        "exposed_services": exposed_services(asset),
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
