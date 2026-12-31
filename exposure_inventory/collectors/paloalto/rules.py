"""Selects the security rules that admit traffic from outside, and the related NAT rules."""

import hashlib
from dataclasses import dataclass, field
from functools import cached_property

from ...netset import RFC1918, IPSet
from .objects import chain_to_list
from .scopes import members, text

# Why a rule was selected. Only EXPOSED and AKAMAI_ONLY meet the "outside source" criteria.
EXPOSED = "exposed"
AKAMAI_ONLY = "akamai_only"
UNCERTAIN = "uncertain_source"
TRUSTED_ONLY = "trusted_only"
PRIVATE_ONLY = "private_only"
PRIVATE_PARTNER_ONLY = "private_partner_only"

BLOCKING = {"deny", "drop", "reset-client", "reset-server", "reset-both"}


def evidence_id(prefix, *parts):
    digest = hashlib.sha256("\x00".join(map(str, parts)).encode()).hexdigest()
    return f"{prefix}-{digest[:12]}"


@dataclass
class Side:
    """The source or destination of a rule."""

    names: list
    leaves: tuple
    negated: bool

    @cached_property
    def listed(self):
        return IPSet([i for leaf in self.leaves for i in leaf.addresses.intervals])

    @cached_property
    def addresses(self):
        return self.listed.complement() if self.negated else self.listed

    @property
    def unresolved(self):
        return [leaf for leaf in self.leaves if leaf.unresolved]

    @property
    def is_broad(self):
        return self.negated or any(
            start == 0 and end in (2**32 - 1, 2**128 - 1) for _, start, end in self.listed.intervals
        )


@dataclass
class SecurityRule:
    id: str
    name: str
    uuid: str
    location: str
    rulebase: str
    xpath: str
    order: int
    action: str
    rule_type: str
    from_zones: list
    to_zones: list
    source: Side
    destination: Side
    applications: list
    services: list
    ports: list
    applies_to: list
    category: str = ""
    zone_roles: list = field(default_factory=list)
    external_source: IPSet = field(default_factory=IPSet)
    restrictions: dict = field(default_factory=dict)
    targets: dict = field(default_factory=dict)
    earlier_denies: list = field(default_factory=list)
    description: str = ""
    tags: list = field(default_factory=list)
    # True only when an earlier deny covers the rule in every device group it applies to.
    fully_blocked: bool = False

    def to_evidence(self):
        def side(value):
            return {
                "members": value.names,
                "negated": value.negated,
                "expansion": [
                    {
                        "chain": chain_to_list(leaf.chain),
                        "addresses": leaf.addresses.to_strings(),
                        "unresolved": leaf.unresolved,
                    }
                    for leaf in value.leaves
                ],
            }

        return {
            "id": self.id,
            "name": self.name,
            "uuid": self.uuid,
            "category": self.category,
            "defined_in": self.location,
            "rulebase": self.rulebase,
            "applies_to_device_groups": self.applies_to,
            "xpath": self.xpath,
            "position": self.order,
            "action": self.action,
            "rule_type": self.rule_type,
            "from_zones": self.from_zones,
            "to_zones": self.to_zones,
            "zone_roles": self.zone_roles,
            "source": side(self.source),
            "destination": side(self.destination),
            "external_source_addresses": self.external_source.to_strings(),
            "applications": self.applications,
            "services": self.services,
            "ports": [f"{p}/{a}" if a == b else f"{p}/{a}-{b}" for p, a, b in self.ports],
            "other_conditions": self.restrictions,
            "target_firewalls": self.targets,
            "earlier_deny_rules": self.earlier_denies,
            "fully_blocked_by_earlier_deny": self.fully_blocked,
            "description": self.description,
            "tags": self.tags,
        }


@dataclass
class NatRule:
    id: str
    name: str
    location: str
    rulebase: str
    xpath: str
    from_zones: list
    kind: str
    original: IPSet
    translated: IPSet
    translated_names: list
    original_chains: list
    applies_to: list
    port: str = ""
    unresolved: list = field(default_factory=list)

    def translate(self, addresses):
        """Internal addresses for a public address. One-to-one mappings are resolved exactly."""
        single = addresses.single()
        if single and self.original.size() == self.translated.size() and len(self.translated.intervals) == 1:
            offset = self.original.offset_of(single)
            if offset is not None:
                return [self.translated.at(offset)]
        return self.translated.to_strings()

    def to_evidence(self):
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "defined_in": self.location,
            "rulebase": self.rulebase,
            "xpath": self.xpath,
            "from_zones": self.from_zones,
            "applies_to_device_groups": self.applies_to,
            "original_destination": self.original.to_strings(),
            "original_expansion": self.original_chains,
            "translated_to": self.translated.to_strings(),
            "translated_members": self.translated_names,
            "translated_port": self.port,
            "unresolved": self.unresolved,
        }


class RuleReader:
    def __init__(self, scopes, addresses, services, config):
        self._scopes = scopes
        self._addresses = addresses
        self._services = services
        self._external = set(config.firewall.external_zones)
        self._partner = set(config.firewall.partner_zones)
        self._exclude_private = config.firewall.exclude_private_partner_sources
        self._trusted = config.trusted
        self._akamai = config.akamai_ranges
        self.zones_seen = set()

    def _entries(self, device_group, rule_kind):
        """Rules in evaluation order: pre-rules from the top down, post-rules from the bottom up."""
        lineage = self._scopes.lineage(device_group)
        for phase, order in (("pre-rulebase", lineage[::-1]), ("post-rulebase", lineage)):
            for scope in order:
                element = self._scopes.element(scope)
                if element is not None:
                    for entry in element.findall(f"./{phase}/{rule_kind}/rules/entry"):
                        yield scope, phase, entry
        if rule_kind == "security":
            for scope in lineage:
                element = self._scopes.element(scope)
                entry = (
                    None
                    if element is None
                    else element.find("./post-rulebase/default-security-rules/rules/entry[@name='interzone-default']")
                )
                if entry is not None:
                    yield scope, "default-security-rules", entry
                    break

    def _side(self, scope, names, negated):
        names = names or ["any"]
        leaves = {leaf: None for name in names for leaf in self._addresses.expand(scope, name)}
        return Side(names, tuple(leaves), negated)

    def _xpath(self, scope, phase, rule_kind, name):
        middle = f"post-rulebase/{phase}" if phase == "default-security-rules" else f"{phase}/{rule_kind}"
        return f"{self._scopes.xpath(scope)}/{middle}/rules/entry[@name='{name}']"

    def _zones_admit_outside(self, from_zones):
        roles = []
        if "any" in from_zones or self._external & set(from_zones):
            roles.append("external")
        if "any" in from_zones or self._partner & set(from_zones):
            roles.append("partner")
        return [r for r in roles if (self._external if r == "external" else self._partner)]

    def _categorize(self, source, roles):
        addresses = source.addresses
        outside = addresses - self._trusted - RFC1918
        if "partner" in roles and not self._exclude_private:
            outside = outside | (addresses & RFC1918) - self._trusted
        if any(leaf.external for leaf in source.leaves) and not source.negated:
            return EXPOSED, outside
        if outside:
            return (
                AKAMAI_ONLY if self._akamai and outside.issubset(self._akamai) and not source.unresolved else EXPOSED
            ), outside
        if source.unresolved:
            return UNCERTAIN, outside
        if addresses & self._trusted:
            return TRUSTED_ONLY, outside
        return (PRIVATE_PARTNER_ONLY if "partner" in roles else PRIVATE_ONLY), outside

    def security_rules(self):
        """Allow rules from the configured zones, categorized by who can use them."""
        selected = {}
        for device_group in self._scopes.selected:
            denies = []
            for order, (scope, phase, entry) in enumerate(self._entries(device_group, "security"), 1):
                is_default = phase == "default-security-rules"
                from_zones = ["any"] if is_default else members(entry, "from")
                to_zones = ["any"] if is_default else members(entry, "to")
                self.zones_seen.update(from_zones, to_zones)
                action = text(entry, "action")
                roles = self._zones_admit_outside(from_zones)
                if text(entry, "disabled") == "yes" or not roles or action not in BLOCKING | {"allow"}:
                    continue

                source = self._side(
                    device_group,
                    ["any"] if is_default else members(entry, "source"),
                    text(entry, "negate-source") == "yes",
                )
                destination = self._side(
                    device_group,
                    ["any"] if is_default else members(entry, "destination"),
                    text(entry, "negate-destination") == "yes",
                )
                applications = ["any"] if is_default else members(entry, "application")
                services = ["any"] if is_default else members(entry, "service")
                restrictions = {}
                for label in ("source-user", "category", "source-hip", "destination-hip", "hip-profiles"):
                    values = [v for v in members(entry, label) if v != "any"]
                    if values:
                        restrictions[label] = values
                if text(entry, "schedule"):
                    restrictions["schedule"] = text(entry, "schedule")
                targets = {
                    "devices": [e.get("name") for e in entry.findall("./target/devices/entry")],
                    "tags": members(entry, "target/tags"),
                    "negated": text(entry, "target/negate") == "yes",
                }
                if not targets["devices"] and not targets["tags"]:
                    targets = {}
                name = entry.get("name")

                if action in BLOCKING:
                    unconditional = applications == ["any"] and services == ["any"] and not restrictions and not targets
                    denies.append(
                        {
                            "name": name,
                            "scope": scope,
                            "rulebase": phase,
                            "from": set(from_zones),
                            "to": set(to_zones),
                            "source": source,
                            "destination": destination,
                            "unconditional": unconditional,
                            "rule_type": text(entry, "rule-type", "universal"),
                        }
                    )
                    continue

                category, outside = self._categorize(source, roles)
                # The same rule can expand differently per device group when objects are overridden.
                key = (scope, phase, name, source.leaves, destination.leaves)
                earlier = self._earlier_denies(
                    denies, from_zones, to_zones, source, destination, outside or source.addresses
                )
                blocked = any(d["coverage"] == "full" for d in earlier)
                if key in selected:
                    rule = selected[key]
                    rule.applies_to.append(device_group)
                    for deny in earlier:
                        if deny not in rule.earlier_denies:
                            rule.earlier_denies.append(deny)
                    rule.fully_blocked = rule.fully_blocked and blocked
                    continue
                variant = sum(1 for k in selected if k[:3] == key[:3])
                selected[key] = SecurityRule(
                    id=evidence_id("rule", scope, phase, name, variant),
                    name=name,
                    uuid=entry.get("uuid", ""),
                    location=scope,
                    rulebase=phase,
                    xpath=self._xpath(scope, phase, "security", name),
                    order=order,
                    action=action,
                    rule_type=text(entry, "rule-type", "universal"),
                    from_zones=from_zones,
                    to_zones=to_zones,
                    source=source,
                    destination=destination,
                    applications=applications,
                    services=services,
                    ports=self._services.expand(device_group, services),
                    applies_to=[device_group],
                    category=category,
                    zone_roles=roles,
                    external_source=outside,
                    restrictions=restrictions,
                    targets=targets,
                    earlier_denies=earlier,
                    description=text(entry, "description"),
                    tags=members(entry, "tag"),
                    fully_blocked=blocked,
                )
        return list(selected.values())

    def _earlier_denies(self, denies, from_zones, to_zones, source, destination, admitted):
        zones = set(from_zones)
        relevant = zones if "any" not in zones else self._external | self._partner
        relevant = relevant & (self._external | self._partner)
        result = []
        for deny in denies:
            d_source, d_destination = deny["source"], deny["destination"]
            if not ("any" in deny["from"] or deny["from"] & relevant):
                continue
            if not ("any" in deny["to"] or "any" in to_zones or not to_zones or deny["to"] & set(to_zones)):
                continue
            unknown = d_source.unresolved or d_destination.unresolved or source.unresolved or destination.unresolved
            if not unknown and not (
                d_source.addresses.overlaps(admitted) and d_destination.addresses.overlaps(destination.addresses)
            ):
                continue
            full = (
                deny["unconditional"]
                and not unknown
                and deny["rule_type"] == "universal"
                and ("any" in deny["from"] or relevant <= deny["from"])
                and ("any" in deny["to"] or (bool(to_zones) and set(to_zones) <= deny["to"]))
                and admitted.issubset(d_source.addresses)
                and destination.addresses.issubset(d_destination.addresses)
            )
            result.append(
                {
                    "name": deny["name"],
                    "defined_in": deny["scope"],
                    "rulebase": deny["rulebase"],
                    "coverage": "full" if full else "possible",
                }
            )
        return result

    def nat_rules(self):
        """NAT rules that map a public destination to an internal system."""
        found = {}
        for device_group in self._scopes.selected:
            for scope, phase, entry in self._entries(device_group, "nat"):
                if text(entry, "disabled") == "yes":
                    continue
                for nat in self._destination_nat(device_group, scope, phase, entry):
                    key = (scope, phase, nat.name, nat.kind, nat.original, nat.translated)
                    if key in found:
                        found[key].applies_to.append(device_group)
                    else:
                        nat.id = evidence_id("nat", *map(str, key))
                        found[key] = nat
        return list(found.values())

    def _destination_nat(self, device_group, scope, phase, entry):
        name = entry.get("name")
        common = {
            "id": "",
            "name": name,
            "location": scope,
            "rulebase": phase,
            "xpath": self._xpath(scope, phase, "nat", name),
            "applies_to": [device_group],
        }

        def build(kind, zones, original_names, translated_names, port=""):
            original = self._side(device_group, original_names, False)
            translated = self._side(device_group, translated_names, False)
            return NatRule(
                **common,
                from_zones=zones,
                kind=kind,
                original=original.addresses,
                translated=translated.addresses,
                translated_names=translated_names,
                original_chains=[chain_to_list(leaf.chain) for leaf in original.leaves],
                port=port,
                unresolved=[f"{leaf.value}: {leaf.unresolved}" for leaf in original.unresolved + translated.unresolved],
            )

        zones = members(entry, "from")
        for tag in ("destination-translation", "dynamic-destination-translation"):
            target = text(entry, f"{tag}/translated-address")
            if target and self._zones_admit_outside(zones):
                yield build(tag, zones, members(entry, "destination"), [target], text(entry, f"{tag}/translated-port"))
        static = entry.find("./source-translation/static-ip")
        if (
            static is not None
            and text(static, "bi-directional") == "yes"
            and text(static, "translated-address")
            and self._zones_admit_outside(members(entry, "to"))
        ):
            yield build(
                "bi-directional source NAT",
                members(entry, "to"),
                [text(static, "translated-address")],
                members(entry, "source"),
            )
