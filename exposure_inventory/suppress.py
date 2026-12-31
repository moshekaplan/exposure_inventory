"""Leaves chosen rules, addresses and hostnames out of the inventory, but keeps them on record."""

from dataclasses import dataclass
from fnmatch import fnmatchcase

from .correlate import NO_EXPOSURE, RESTRICTED, STATUS_PRIORITY
from .netset import IPSet
from .resolver import normalize

RULE = "rule"
ADDRESS = "address"
HOSTNAME = "hostname"
KINDS = (RULE, ADDRESS, HOSTNAME)


@dataclass(frozen=True)
class Suppression:
    kind: str
    match: str
    reason: str = ""
    # For rules only: the 'name' of a firewall, and the device group that defines the rule.
    firewall: str = ""
    device_group: str = ""

    @property
    def label(self):
        scope = [f"{k} {v}" for k, v in (("firewall", self.firewall), ("device group", self.device_group)) if v]
        return f"{self.kind} {self.match}" + (f" ({', '.join(scope)})" if scope else "")

    def covers_rule(self, rule, firewall):
        return (
            self.kind == RULE
            and (self.match in (rule.name, rule.uuid) or fnmatchcase(rule.name, self.match))
            and self.firewall in ("", firewall)
            and self.device_group in ("", rule.location)
        )

    def covers_asset(self, asset):
        if self.kind == HOSTNAME:
            return asset.kind == "host" and fnmatchcase(asset.name, normalize(self.match))
        if self.kind == ADDRESS and asset.addresses.issubset(IPSet.parse(self.match)):
            # A hostname on Akamai has another way in, whatever its addresses are.
            return bool(asset.addresses) and not (asset.kind == "host" and (asset.properties or asset.protections))
        return False


def select(suppressions, firewalls, correlate):
    """Decides which assets are suppressed.

    `correlate(ignored rule IDs)` returns the resulting assets. Comparing the results with and
    without the suppressed rules shows which assets are reported only because of those rules.
    Returns ([(asset, labels of its suppressions, IDs of its suppressed rules)], {rule ID: labels},
    {suppression: IDs of the matched rules or assets}).
    """
    matched = {s: [] for s in suppressions}
    rules = {}
    for settings, data in firewalls:
        for rule in data.rules:
            for suppression in suppressions:
                if suppression.covers_rule(rule, settings.name):
                    rules.setdefault(rule.id, []).append(suppression.label)
                    matched[suppression].append(rule.id)

    complete = correlate(frozenset())
    remaining = {a.id: a for a in correlate(frozenset(rules))} if rules else {a.id: a for a in complete}
    result = []
    for asset in complete:
        labels = []
        for suppression in suppressions:
            if suppression.covers_asset(asset):
                labels.append(suppression.label)
                matched[suppression].append(asset.id)
        ignored = [rule_id for rule_id in asset.rules if rule_id in rules]
        rest = remaining.get(asset.id)
        if ignored and _only_clear_without(asset, rest):
            labels += [label for rule_id in ignored for label in rules[rule_id]]
        # Suppressed assets keep their full evidence; the others are judged without the ignored rules.
        shown = asset if labels or rest is None else rest
        result.append((shown, list(dict.fromkeys(labels)), sorted(ignored)))
    return result, rules, matched


def _only_clear_without(asset, rest):
    """True if ignoring rules would hide the asset or make it look safer than it is."""
    if rest is None:
        return True
    safer = STATUS_PRIORITY.index(rest.status) > STATUS_PRIORITY.index(asset.status)
    return safer and rest.status in (RESTRICTED, NO_EXPOSURE)
