"""Vendor-neutral data that sources produce and the analysis consumes.

Collectors translate a vendor's configuration into these types. Everything after that, such as
deciding who counts as an outside source, is shared and must not depend on a vendor.
"""

import hashlib
from dataclasses import dataclass, field
from functools import cached_property
from typing import ClassVar

from .netset import IPSet

ALLOW = "allow"
DENY = "deny"
ANY = "any"

# DNS record types that make a name a host. The last two are Akamai's own alias types.
HOST_TYPES = ("A", "AAAA", "CNAME", "AKAMAICDN", "AKAMAITLC")


def evidence_id(prefix, *parts):
    digest = hashlib.sha256("\x00".join(map(str, parts)).encode()).hexdigest()
    return f"{prefix}-{digest[:12]}"


def assign_ids(items, source, qualified):
    """Marks where items came from and gives them stable IDs.

    `qualified` adds the source to the ID, for setups with several sources of the same kind.
    """
    for item in items:
        item.source_key = source
        item.id = evidence_id(item.id_prefix, *([source] if qualified else []), *item.identity)


# Address expansion


def step(kind, name, scope="", detail=""):
    """One step of an expansion, such as a group or an address object."""
    pairs = (("type", kind), ("name", name), ("scope", scope), ("detail", detail))
    return tuple(sorted((k, v) for k, v in pairs if v))


def chain_to_list(chain):
    return [dict(item) for item in chain]


@dataclass(frozen=True)
class Leaf:
    """One end point of the expansion of a rule member.

    kind:        'fqdn' if `value` is a hostname; anything else is only shown
    chain:       the steps that led here, made with step()
    unresolved:  why the addresses are unknown or incomplete; '' if they are known
    external:    as a source, it counts as outside whatever addresses are listed
    """

    kind: str
    value: str
    addresses: IPSet = IPSet()
    chain: tuple = ()
    unresolved: str = ""
    external: bool = False
    tags: tuple = ()


@dataclass
class Side:
    """The source or destination of a rule."""

    names: list
    leaves: tuple
    negated: bool = False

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
        return self.negated or self.listed.covers_a_whole_family()

    def to_evidence(self):
        return {
            "members": self.names,
            "negated": self.negated,
            "expansion": [
                {
                    "chain": chain_to_list(leaf.chain),
                    "addresses": leaf.addresses.to_strings(),
                    "unresolved": leaf.unresolved,
                }
                for leaf in self.leaves
            ],
        }


# Firewalls


@dataclass
class ParsedRule:
    """A security rule as the firewall defines it, without any judgment.

    `destination` must hold the addresses that outside clients connect to, before destination NAT.
    If a firewall's rules use the translated addresses, the collector must convert them.
    """

    name: str
    action: str  # ALLOW or DENY
    from_zones: list
    to_zones: list
    source: Side
    destination: Side
    enabled: bool = True
    applications: list = field(default_factory=lambda: [ANY])
    services: list = field(default_factory=lambda: [ANY])
    ports: list = field(default_factory=list)  # (protocol, first port, last port)
    # The applications after expanding groups, if that differs, and whether each may use its usual ports.
    expanded_applications: list = field(default_factory=list)
    default_ports: bool = False
    rule_type: str = "universal"
    # Other conditions that narrow the rule, such as users or schedules.
    restrictions: dict = field(default_factory=dict)
    # Set if the rule applies only to some of the firewalls that share the policy.
    targets: dict = field(default_factory=dict)
    # Where to find the rule: the policy that defines it, its section, and an exact location.
    location: str = ""
    rulebase: str = ""
    xpath: str = ""
    uuid: str = ""
    description: str = ""
    tags: list = field(default_factory=list)

    @property
    def port_strings(self):
        return [f"{p}/{a}" if a == b else f"{p}/{a}-{b}" for p, a, b in self.ports]

    @property
    def exposed_ports(self):
        """The ports for display. Services that could not be translated into ports are shown by name."""
        if ANY in self.services:
            return ["any port"]
        return (["default ports"] if self.default_ports else []) + self.port_strings or self.services


@dataclass
class Policy:
    """Rules in the order in which one firewall, or group of identical firewalls, evaluates them."""

    name: str
    rules: list


@dataclass
class SecurityRule(ParsedRule):
    """An allow rule from an outside zone, with the results of the analysis."""

    id: str = ""
    source_key: str = ""
    # Distinguishes versions of a rule that expand differently per policy.
    variant: int = 0
    order: int = 0
    applies_to: list = field(default_factory=list)
    category: str = ""
    zone_roles: list = field(default_factory=list)
    external_source: IPSet = field(default_factory=IPSet)
    earlier_denies: list = field(default_factory=list)
    # True only when an earlier deny covers the rule in every policy it applies to.
    fully_blocked: bool = False
    # For a rule that admits Akamai: the other outside addresses it admits.
    besides_akamai: IPSet = field(default_factory=IPSet)

    id_prefix: ClassVar = "rule"

    @property
    def identity(self):
        return self.location, self.rulebase, self.name, self.variant

    def to_evidence(self):
        return {
            "id": self.id,
            "found_in": self.source_key,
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
            "source": self.source.to_evidence(),
            "destination": self.destination.to_evidence(),
            "external_source_addresses": self.external_source.to_strings(),
            "applications": self.applications,
            "services": self.services,
            "ports": self.port_strings,
            "expanded_applications": self.expanded_applications or self.applications,
            "other_conditions": self.restrictions,
            "target_firewalls": self.targets,
            "earlier_deny_rules": self.earlier_denies,
            "fully_blocked_by_earlier_deny": self.fully_blocked,
            "description": self.description,
            "tags": self.tags,
        }


@dataclass
class NatRule:
    """Maps addresses that outside clients use (`original`) to internal systems (`translated`)."""

    name: str
    from_zones: list
    original: IPSet
    translated: IPSet
    kind: str = "destination NAT"
    location: str = ""
    rulebase: str = ""
    xpath: str = ""
    translated_names: list = field(default_factory=list)
    original_chains: list = field(default_factory=list)
    applies_to: list = field(default_factory=list)
    port: str = ""
    unresolved: list = field(default_factory=list)
    id: str = ""
    source_key: str = ""

    id_prefix: ClassVar = "nat"

    @property
    def identity(self):
        return self.location, self.rulebase, self.name, self.kind, self.original, self.translated

    def translate(self, addresses):
        """Internal addresses for a public address. One-to-one mappings are resolved exactly."""
        one_to_one = self.original.size() == self.translated.size()
        if one_to_one and len(self.original.intervals) == len(self.translated.intervals) == 1:
            return self.translated.slice_like(addresses & self.original, self.original).to_strings()
        return self.translated.to_strings()

    def to_evidence(self):
        return {
            "id": self.id,
            "found_in": self.source_key,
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


@dataclass
class DeviceService:
    """A service of the firewall itself on an outside interface, such as a VPN portal."""

    service: str
    name: str
    interface: str
    zone: str
    addresses: IPSet
    address_text: list
    template: str = ""
    xpath: str = ""
    permitted: IPSet = field(default_factory=IPSet.everything)
    permitted_text: list = field(default_factory=lambda: [ANY])
    id: str = ""
    source_key: str = ""

    id_prefix: ClassVar = "device"

    @property
    def identity(self):
        return self.template, self.service, self.name, self.interface

    def to_evidence(self):
        return {
            "id": self.id,
            "found_in": self.source_key,
            "service": self.service,
            "name": self.name,
            "template": self.template,
            "xpath": self.xpath,
            "interface": self.interface,
            "zone": self.zone,
            "addresses": self.address_text,
            "permitted_sources": self.permitted_text,
        }


@dataclass
class FirewallData:
    """What a firewall collector returns. Only `policies` is required."""

    policies: list = field(default_factory=list)
    nat_rules: list = field(default_factory=list)
    device_services: list = field(default_factory=list)
    # {external zone: [reasons]} if private addresses may be reachable from it, e.g. through a tunnel.
    private_paths: dict = field(default_factory=dict)
    # External zones for which that could not be determined.
    unchecked_zones: set = field(default_factory=set)
    # Shown with the source in the report, e.g. 'origin', 'sha256' or 'loaded_at'.
    details: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    # True if only part of the configuration could be read.
    failed: bool = False
    # Filled in by the analysis.
    rules: list = field(default_factory=list)


# DNS


@dataclass
class DnsRecord:
    """A record set. Names and zones are lower case without a trailing dot."""

    zone: str
    name: str
    type: str
    values: list
    ttl: int | None = None
    id: str = ""
    source_key: str = ""

    id_prefix: ClassVar = "dns"

    @property
    def identity(self):
        return self.zone, self.name, self.type

    def to_evidence(self):
        evidence = dict(vars(self))
        evidence["found_in"] = evidence.pop("source_key")
        return evidence


@dataclass
class DnsData:
    """What a DNS collector returns."""

    zones: list = field(default_factory=list)  # dicts with at least 'zone'
    records: list = field(default_factory=list)
    details: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    # True if some zones or records could not be read.
    failed: bool = False
