"""Answers "who can reach these addresses through the firewalls?", with the evidence."""

from dataclasses import dataclass

from . import policy as r
from .collectors.akamai_ranges import FORMER_ORIGIN_IP_ACL
from .netset import NOT_INTERNET_ROUTABLE, RFC1918, IntervalIndex, IPSet

EXPOSED = "exposed"
REVIEW = "review"
AKAMAI = "akamai_only"
TRUSTED = "trusted_only"
PRIVATE = "private_only"
UNROUTABLE = "unroutable_destination"
NONE = "none"
# No outsider can use rules in these states, so their destinations need no attention.
HARMLESS = (TRUSTED, PRIVATE)
PRIORITY = [EXPOSED, REVIEW, AKAMAI, TRUSTED, PRIVATE, UNROUTABLE, NONE]

RULE_STATE = {
    r.EXPOSED: EXPOSED,
    r.UNCERTAIN: REVIEW,
    r.AKAMAI_ONLY: AKAMAI,
    r.TRUSTED_ONLY: TRUSTED,
    r.PRIVATE_ONLY: PRIVATE,
    r.PRIVATE_PARTNER_ONLY: PRIVATE,
}


@dataclass
class Match:
    state: str
    reason: str
    rule: object = None
    chains: tuple = ()
    service: object = None
    # True if it covers only some of the addresses asked about, so it says nothing about the rest.
    partial: bool = False


def worst(states):
    return min(states, key=PRIORITY.index, default=NONE)


class FirewallView:
    def __init__(self, firewalls, config, ignored=frozenset(), own_only=False):
        """`firewalls` holds (FirewallSettings, FirewallData) tuples, `ignored` the IDs of suppressed rules.

        `own_only` treats destinations outside RFC1918 and the organization's public space as not its systems.
        """
        self._ignored = ignored
        self.rules = [rule for _, data in firewalls for rule in data.rules]
        self.nat_rules = [nat for _, data in firewalls for nat in data.nat_rules]
        self.services = [service for _, data in firewalls for service in data.device_services]
        # Zone names and private paths only mean something within their own firewall.
        self._context = {settings.key: (settings, data) for settings, data in firewalls}
        self._trusted = config.trusted
        self._cache = {}
        self.behind = config.trusted
        self.nat_targets = IPSet()
        for nat in self.nat_rules:
            if not nat.original.covers_a_whole_family():
                self.behind = self.behind | nat.original
                self.nat_targets = self.nat_targets | nat.translated
        for service in self.services:
            self.behind = self.behind | service.addresses
        self._own, self.nat_outside_ranges = None, []
        if own_only:
            base = RFC1918 | config.trusted
            self._own = base
            for service in self.services:
                self._own = self._own | service.addresses
            for nat in self.nat_rules:
                # An address that leads to an internal system is yours, even if its range is not configured.
                leads_inside = nat.translated.overlaps(base) or nat.unresolved
                if nat.original and leads_inside and not nat.original.covers_a_whole_family():
                    self._own = self._own | nat.original
                    if not nat.original.issubset(base):
                        self.nat_outside_ranges.append(nat)
        self._broad_rules = [rule for rule in self.rules if rule.destination.is_broad]
        self._leaf_index = IntervalIndex(
            [
                (leaf.addresses, (rule, leaf))
                for rule in self.rules
                if not rule.destination.is_broad
                for leaf in rule.destination.leaves
            ]
        )
        self._service_index = IntervalIndex([(s.addresses, s) for s in self.services])
        self._nat_index = IntervalIndex(
            [(nat.original, nat) for nat in self.nat_rules if not nat.original.covers_a_whole_family()]
        )

    def suffix(self, item):
        """Names the firewall of a rule or service, if firewalls have names."""
        name = self._context[item.source_key][0].name
        return f" on {name}" if name else ""

    def leads_outside(self, rule):
        """True for rules whose destination is itself an external zone, such as partner internet access."""
        return bool(rule.to_zones) and set(rule.to_zones) <= set(self._context[rule.source_key][0].external_zones)

    def is_own(self, addresses):
        return self._own is None or addresses.overlaps(self._own)

    def own_part(self, addresses):
        return addresses if self._own is None else addresses & self._own

    def is_external(self, rule, leaf):
        """True if a destination is certainly not one of the organization's systems."""
        if self._own is None:
            return False
        if leaf.addresses and not leaf.addresses.covers_a_whole_family():
            if leaf.addresses.overlaps(self._own):
                return False
            if not leaf.unresolved:
                return True
        # The addresses are open or unknown, but the rule only leads back out of the firewall.
        return self.leads_outside(rule)

    def is_external_broad(self, rule):
        """The same for a rule whose destination is 'any' or 'everything except ...'."""
        if self._own is None:
            return False
        only_others = not rule.destination.unresolved and not rule.destination.addresses.overlaps(self._own)
        return only_others or self.leads_outside(rule)

    def private_path(self, rule):
        """Why private destinations may be reachable from the rule's external zones, or ''."""
        settings, data = self._context[rule.source_key]
        zones = [z for z in sorted(set(settings.external_zones)) if "any" in rule.from_zones or z in rule.from_zones]
        return "; ".join(f"zone {z} {reason}" for z in zones for reason in data.private_paths.get(z, []))

    def is_unroutable(self, rule, addresses):
        """True if only the internet could use the rule, and it cannot route to these addresses."""
        return bool(
            self._context[rule.source_key][0].exclude_private_external_destinations
            and addresses
            and addresses.issubset(RFC1918)
            and "partner" not in rule.zone_roles
            and not self.private_path(rule)
        )

    def excluded_destinations(self, rule):
        """Returns (unroutable private ones, external ones, whether the rule has no other destination)."""
        if RULE_STATE[rule.category] in HARMLESS:
            return [], [], False
        if rule.destination.negated:
            external = self.is_external_broad(rule)
            return [], [f"everything except {', '.join(rule.destination.names)}"] if external else [], external
        others = [self.is_external(rule, leaf) for leaf in rule.destination.leaves]
        external = [
            a
            for leaf, other in zip(rule.destination.leaves, others, strict=True)
            if other
            for a in ([leaf.value] if leaf.value == "any" or not leaf.addresses else leaf.addresses.to_strings())
        ]
        hits = [not leaf.unresolved and self.is_unroutable(rule, leaf.addresses) for leaf in rule.destination.leaves]
        excluded = [
            a
            for leaf, hit in zip(rule.destination.leaves, hits, strict=True)
            if hit
            for a in leaf.addresses.to_strings()
        ]
        everything = bool(hits) and all(hit or other for hit, other in zip(hits, others, strict=True))
        return list(dict.fromkeys(excluded)), list(dict.fromkeys(external)), everything

    def rule_state(self, rule, addresses=None):
        """The state of one rule for a destination, and why."""
        state = RULE_STATE[rule.category]
        label = f"Rule '{rule.name}'{self.suffix(rule)}"
        if self.is_unroutable(rule, addresses):
            hint = (
                " (it is the internal address of a NAT rule, but the firewall matches the public one)"
                if addresses.overlaps(self.nat_targets)
                else ""
            )
            return UNROUTABLE, f"{label} allows internet sources to a private address they cannot route to{hint}"
        if rule.fully_blocked and state not in HARMLESS:
            return REVIEW, f"{label} would allow access, but an earlier deny rule appears to block it completely"
        if state == EXPOSED:
            if addresses and addresses.issubset(NOT_INTERNET_ROUTABLE) and "partner" not in rule.zone_roles:
                if addresses.overlaps(self.nat_targets) and addresses.issubset(RFC1918):
                    return REVIEW, (
                        f"{label} uses the internal (post-NAT) address; the firewall matches the public "
                        "address, so the rule may not work as intended"
                    )
                path = self.private_path(rule)
                return REVIEW, f"{label} allows outside sources to a private address" + (
                    f", which may be reachable because {path}" if path else " that the internet cannot route to"
                )
            if self.leads_outside(rule) and not (addresses and addresses.overlaps(self.behind)):
                return REVIEW, f"{label} leads to an external zone, so the destination may not be your system"
            if addresses and addresses.issubset(NOT_INTERNET_ROUTABLE) and "external" in rule.zone_roles:
                path = self.private_path(rule)
                return EXPOSED, (
                    f"{label} allows sources outside the trusted range to a private address, through the "
                    "partner zone"
                    + (f" (also possible from outside: {path})" if path else " rather than from the internet")
                )
            return EXPOSED, f"{label} allows sources outside the trusted range{self._besides_akamai(rule)}"
        return state, {
            REVIEW: f"{label} has sources that could not be determined",
            AKAMAI: f"{label} allows only Akamai's origin access ranges",
            TRUSTED: f"{label} allows only the trusted public range",
            PRIVATE: f"{label} allows only private source addresses",
        }[state]

    @staticmethod
    def _besides_akamai(rule):
        if not rule.besides_akamai:
            return ""
        others = rule.besides_akamai.to_strings()
        text = f": besides Akamai, {', '.join(others[:5])}{', ...' if len(others) > 5 else ''}"
        if rule.besides_akamai.overlaps(FORMER_ORIGIN_IP_ACL):
            text += ". Akamai no longer uses some of these to connect to origins"
        return text

    def service_state(self, service):
        outside = service.permitted - self._trusted - RFC1918
        where = f"{service.interface}{self.suffix(service)}"
        if outside:
            return EXPOSED, f"{service.service} is available on {where} in zone {service.zone}"
        return TRUSTED, f"{service.service} on {where} accepts only the trusted range"

    def matches(self, addresses):
        return self._matches(addresses)[0]

    def only_suppressed(self, addresses):
        """True if rules cover these addresses, but all of them are suppressed."""
        kept, ignored = self._matches(addresses)
        return bool(ignored) and not kept

    def _matches(self, addresses):
        if addresses not in self._cache:
            kept, ignored = [], []
            for match in self._find(addresses):
                (ignored if match.rule and match.rule.id in self._ignored else kept).append(match)
            self._cache[addresses] = kept, ignored
        return self._cache[addresses]

    def _find(self, addresses):
        found = []
        if not addresses:
            return found
        chains = {}
        for rule, leaf in self._leaf_index.overlapping(addresses):
            entry = chains.setdefault(rule.id, (rule, [], []))
            entry[1].append(leaf.chain)
            entry[2].extend(leaf.addresses.intervals)
        # "Any" says nothing about systems hosted elsewhere.
        if addresses.issubset(self.behind):
            for rule in self._broad_rules:
                if not self.leads_outside(rule) and rule.destination.addresses.overlaps(addresses):
                    chains[rule.id] = (rule, [leaf.chain for leaf in rule.destination.leaves], addresses.intervals)
        for rule, matched, covered in chains.values():
            state, reason = self.rule_state(rule, addresses)
            partial = not addresses.issubset(IPSet(covered))
            found.append(Match(state, reason, rule=rule, chains=tuple(matched), partial=partial))
        for service in self._service_index.overlapping(addresses):
            state, reason = self.service_state(service)
            found.append(Match(state, reason, service=service, partial=not addresses.issubset(service.addresses)))
        return found

    def covered_parts(self, rule, addresses):
        """The parts of these addresses that the rule's destinations cover, one for each destination."""
        if rule.destination.is_broad:
            return [addresses & rule.destination.addresses]
        parts = (addresses & leaf.addresses for leaf in rule.destination.leaves)
        return [part for part in parts if part]

    def nat_for(self, addresses):
        return self._nat_index.overlapping(addresses)
