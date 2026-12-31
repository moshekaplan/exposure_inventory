"""Answers "who can reach these addresses through the firewall?", with the evidence."""

from dataclasses import dataclass

from .collectors.paloalto import rules as r
from .netset import NOT_INTERNET_ROUTABLE, RFC1918, IntervalIndex, IPSet

EXPOSED = "exposed"
REVIEW = "review"
AKAMAI = "akamai_only"
TRUSTED = "trusted_only"
PRIVATE = "private_only"
UNROUTABLE = "unroutable_destination"
NONE = "none"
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


def worst(states):
    return min(states, key=PRIORITY.index, default=NONE)


class FirewallView:
    def __init__(self, data, config, available):
        self.available = available
        self.rules = data.rules
        self.nat_rules = data.nat_rules
        self.services = data.device_services
        self._external_zones = set(config.firewall.external_zones)
        self._trusted = config.trusted
        self._exclude_private = config.firewall.exclude_private_external_destinations
        self._private_paths = data.private_paths
        self._cache = {}
        self.behind = config.owned
        self.nat_targets = IPSet()
        for nat in self.nat_rules:
            if not self.is_broad(nat.original):
                self.behind = self.behind | nat.original
                self.nat_targets = self.nat_targets | nat.translated
        for service in self.services:
            self.behind = self.behind | service.addresses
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
        self._nat_index = IntervalIndex([(n.original, n) for n in self.nat_rules if not self.is_broad(n.original)])

    @staticmethod
    def is_broad(addresses):
        return any(start == 0 and end in (2**32 - 1, 2**128 - 1) for _, start, end in addresses.intervals)

    def leads_outside(self, rule):
        """True for rules whose destination is itself an external zone, such as partner internet access."""
        return bool(rule.to_zones) and set(rule.to_zones) <= self._external_zones

    def private_path(self, rule):
        """Why private destinations may be reachable from the rule's external zones, or ''."""
        zones = self._external_zones if "any" in rule.from_zones else self._external_zones & set(rule.from_zones)
        return "; ".join(f"zone {z} {reason}" for z in sorted(zones) for reason in self._private_paths.get(z, []))

    def is_unroutable(self, rule, addresses):
        """True if only the internet could use the rule, and it cannot route to these addresses."""
        return bool(
            self._exclude_private
            and addresses
            and addresses.issubset(RFC1918)
            and "partner" not in rule.zone_roles
            and not self.private_path(rule)
        )

    def excluded_destinations(self, rule):
        """Returns (excluded addresses, whether the rule has no other destination)."""
        if rule.destination.negated or RULE_STATE[rule.category] == PRIVATE:
            return [], False
        hits = [not leaf.unresolved and self.is_unroutable(rule, leaf.addresses) for leaf in rule.destination.leaves]
        excluded = [
            a
            for leaf, hit in zip(rule.destination.leaves, hits, strict=True)
            if hit
            for a in leaf.addresses.to_strings()
        ]
        return list(dict.fromkeys(excluded)), bool(hits) and all(hits)

    def rule_state(self, rule, addresses=None):
        """The state of one rule for a destination, and why."""
        state = RULE_STATE[rule.category]
        label = f"Rule '{rule.name}'"
        if self.is_unroutable(rule, addresses):
            hint = (
                " (it is the internal address of a NAT rule, but PAN-OS matches the public one)"
                if addresses.overlaps(self.nat_targets)
                else ""
            )
            return UNROUTABLE, f"{label} allows internet sources to a private address they cannot route to{hint}"
        if rule.fully_blocked:
            return REVIEW, f"{label} would allow access, but an earlier deny rule appears to block it completely"
        if state == EXPOSED:
            if addresses and addresses.issubset(NOT_INTERNET_ROUTABLE) and "partner" not in rule.zone_roles:
                if addresses.overlaps(self.nat_targets) and addresses.issubset(RFC1918):
                    return REVIEW, (
                        f"{label} uses the internal (post-NAT) address; PAN-OS matches the public "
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
            return EXPOSED, f"{label} allows sources outside the trusted range"
        return state, {
            REVIEW: f"{label} has sources that could not be determined",
            AKAMAI: f"{label} allows only Akamai's origin access ranges",
            TRUSTED: f"{label} allows only the trusted public range",
            PRIVATE: f"{label} allows only private source addresses",
        }[state]

    def service_state(self, service):
        outside = service.permitted - self._trusted - RFC1918
        if outside:
            return EXPOSED, f"{service.service} is available on {service.interface} in zone {service.zone}"
        return TRUSTED, f"{service.service} on {service.interface} accepts only the trusted range"

    def matches(self, addresses):
        if addresses not in self._cache:
            self._cache[addresses] = self._find(addresses)
        return self._cache[addresses]

    def _find(self, addresses):
        found = []
        if not addresses:
            return found
        chains = {}
        for rule, leaf in self._leaf_index.overlapping(addresses):
            chains.setdefault(rule.id, (rule, []))[1].append(leaf.chain)
        # "Any" says nothing about systems hosted elsewhere.
        if addresses.issubset(self.behind):
            for rule in self._broad_rules:
                if not self.leads_outside(rule) and rule.destination.addresses.overlaps(addresses):
                    chains[rule.id] = (rule, [leaf.chain for leaf in rule.destination.leaves])
        for rule, matched in chains.values():
            state, reason = self.rule_state(rule, addresses)
            found.append(Match(state, reason, rule=rule, chains=tuple(matched)))
        for service in self._service_index.overlapping(addresses):
            state, reason = self.service_state(service)
            found.append(Match(state, reason, service=service))
        return found

    def nat_for(self, addresses):
        return self._nat_index.overlapping(addresses)
