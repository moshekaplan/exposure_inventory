"""Finds the rules that admit traffic from outside. Works the same for every firewall type."""

from .collectors.akamai_ranges import FORMER_ORIGIN_IP_ACL
from .models import ALLOW, ANY, DENY, SecurityRule
from .netset import RFC1918, IPSet

# Why a rule was selected. Only EXPOSED and AKAMAI_ONLY meet the "outside source" criteria.
EXPOSED = "exposed"
AKAMAI_ONLY = "akamai_only"
UNCERTAIN = "uncertain_source"
TRUSTED_ONLY = "trusted_only"
PRIVATE_ONLY = "private_only"
PRIVATE_PARTNER_ONLY = "private_partner_only"


def analyze(data, settings, config, akamai_ranges):
    """Fills in data.rules and drops NAT rules that outside traffic cannot use."""
    data.rules = _Analyzer(settings, config, akamai_ranges).select(data.policies)
    data.nat_rules = [nat for nat in data.nat_rules if settings.zone_roles(nat.from_zones)]
    seen = {zone for policy in data.policies for rule in policy.rules for zone in rule.from_zones + rule.to_zones}
    for zone in settings.zones:
        if zone not in seen:
            similar = [z for z in sorted(seen) if z.lower() == zone.lower()]
            hint = f" Did you mean '{similar[0]}'? Zone names are case-sensitive." if similar else ""
            data.warnings.append(f"Zone '{zone}' is not used by any security rule.{hint}")
    return data


class _Analyzer:
    def __init__(self, settings, config, akamai_ranges):
        self._settings = settings
        self._trusted = config.trusted
        self._akamai = akamai_ranges

    def select(self, policies):
        selected = {}
        for policy in policies:
            denies = []
            for order, rule in enumerate(policy.rules, 1):
                roles = self._settings.zone_roles(rule.from_zones)
                if not rule.enabled or not roles:
                    continue
                if rule.action == DENY:
                    denies.append(rule)
                elif rule.action == ALLOW:
                    self._add(selected, policy.name, order, rule, roles, denies)
        return list(selected.values())

    def _add(self, selected, policy_name, order, rule, roles, denies):
        category, outside = self._categorize(rule.source, roles)
        earlier = self._earlier_denies(denies, rule, outside or rule.source.addresses)
        blocked = any(d["coverage"] == "full" for d in earlier)
        # A shared rule can expand differently per policy when objects are overridden.
        key = (rule.location, rule.rulebase, rule.name, rule.source.leaves, rule.destination.leaves)
        key += (tuple(rule.ports), tuple(rule.expanded_applications))
        if key in selected:
            known = selected[key]
            known.applies_to.append(policy_name)
            known.earlier_denies += [deny for deny in earlier if deny not in known.earlier_denies]
            known.fully_blocked = known.fully_blocked and blocked
            return
        selected[key] = SecurityRule(
            **vars(rule),
            variant=sum(1 for k in selected if k[:3] == key[:3]),
            order=order,
            applies_to=[policy_name],
            category=category,
            zone_roles=roles,
            external_source=outside,
            earlier_denies=earlier,
            fully_blocked=blocked,
            besides_akamai=self._besides_akamai(rule.source, outside) if category == EXPOSED else IPSet(),
        )

    def _categorize(self, source, roles):
        addresses = source.addresses
        outside = addresses - self._trusted - RFC1918
        if "partner" in roles and not self._settings.exclude_private_partner_sources:
            outside = outside | (addresses & RFC1918) - self._trusted
        if any(leaf.external for leaf in source.leaves) and not source.negated:
            return EXPOSED, outside
        if outside:
            only_akamai = self._akamai and outside.issubset(self._akamai) and not source.unresolved
            return (AKAMAI_ONLY if only_akamai else EXPOSED), outside
        if source.unresolved:
            return UNCERTAIN, outside
        if addresses & self._trusted:
            return TRUSTED_ONLY, outside
        return (PRIVATE_PARTNER_ONLY if "partner" in roles else PRIVATE_ONLY), outside

    def _besides_akamai(self, source, outside):
        known = self._akamai | FORMER_ORIGIN_IP_ACL if self._akamai else IPSet()
        admits_akamai = any(leaf.addresses and leaf.addresses.issubset(known) for leaf in source.leaves)
        if source.negated or not admits_akamai or outside.covers_a_whole_family():
            return IPSet()
        return outside - self._akamai

    def _earlier_denies(self, denies, rule, admitted):
        """Earlier deny rules that may overlap, and whether one of them covers the rule completely."""
        outside_zones, to_zones = set(self._settings.zones), set(rule.to_zones)
        relevant = outside_zones if ANY in rule.from_zones else outside_zones & set(rule.from_zones)
        source, destination = rule.source, rule.destination
        result = []
        for deny in denies:
            deny_from, deny_to = set(deny.from_zones), set(deny.to_zones)
            if ANY not in deny_from and not deny_from & relevant:
                continue
            if ANY not in deny_to and ANY not in to_zones and to_zones and not deny_to & to_zones:
                continue
            sides = (deny.source, deny.destination, source, destination)
            unknown = any(leaf.unresolved or leaf.external for side in sides for leaf in side.leaves)
            if not unknown and not (
                deny.source.addresses.overlaps(admitted) and deny.destination.addresses.overlaps(destination.addresses)
            ):
                continue
            unconditional = (
                deny.applications == [ANY]
                and deny.services == [ANY]
                and not deny.restrictions
                and not deny.targets
                and deny.rule_type == "universal"
            )
            full = (
                unconditional
                and not unknown
                and (ANY in deny_from or relevant <= deny_from)
                and (ANY in deny_to or (bool(to_zones) and to_zones <= deny_to))
                and admitted.issubset(deny.source.addresses)
                and destination.addresses.issubset(deny.destination.addresses)
            )
            result.append(
                {
                    "name": deny.name,
                    "defined_in": deny.location,
                    "rulebase": deny.rulebase,
                    "coverage": "full" if full else "possible",
                }
            )
        return result
