"""Translates Panorama security and NAT rules into the vendor-neutral model."""

from ...models import ALLOW, ANY, DENY, Leaf, NatRule, ParsedRule, Policy, Side, chain_to_list
from .objects import expand_applications
from .scopes import members, text

ACTIONS = {
    "allow": ALLOW,
    "deny": DENY,
    "drop": DENY,
    "reset-client": DENY,
    "reset-server": DENY,
    "reset-both": DENY,
}
DEFAULT_RULES = "default-security-rules"


class RuleReader:
    def __init__(self, scopes, addresses, services, settings):
        self._scopes = scopes
        self._addresses = addresses
        self._services = services
        self._settings = settings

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
                    else element.find(f"./post-rulebase/{DEFAULT_RULES}/rules/entry[@name='interzone-default']")
                )
                if entry is not None:
                    yield scope, DEFAULT_RULES, entry
                    break

    def _side(self, scope, names, negated=False, needed=True):
        names = names or [ANY]
        if not needed:
            # Expanding hostnames takes slow DNS lookups, and the analysis skips these rules anyway.
            reason = "Not expanded, as the rule is disabled or does not apply to an outside zone"
            return Side(names, tuple(Leaf("not-expanded", name, unresolved=reason) for name in names), negated)
        leaves = {leaf: None for name in names for leaf in self._addresses.expand(scope, name)}
        return Side(names, tuple(leaves), negated)

    def _xpath(self, scope, phase, rule_kind, name):
        middle = f"post-rulebase/{phase}" if phase == DEFAULT_RULES else f"{phase}/{rule_kind}"
        return f"{self._scopes.xpath(scope)}/{middle}/rules/entry[@name='{name}']"

    def policies(self):
        """One policy per device group, including the rules it inherits."""
        return [
            Policy(
                device_group,
                [
                    self._security_rule(device_group, scope, phase, entry)
                    for scope, phase, entry in self._entries(device_group, "security")
                    if text(entry, "action") in ACTIONS
                ],
            )
            for device_group in self._scopes.selected
        ]

    def _security_rule(self, device_group, scope, phase, entry):
        name = entry.get("name")

        def field(path):
            # The built-in rules match everything and have no match conditions of their own.
            return [ANY] if phase == DEFAULT_RULES else members(entry, path)

        restrictions = {}
        for label in ("source-user", "category", "source-hip", "destination-hip", "hip-profiles"):
            values = [v for v in members(entry, label) if v != ANY]
            if values:
                restrictions[label] = values
        if text(entry, "schedule"):
            restrictions["schedule"] = text(entry, "schedule")
        targets = {
            "devices": [e.get("name") for e in entry.findall("./target/devices/entry")],
            "tags": members(entry, "target/tags"),
            "negated": text(entry, "target/negate") == "yes",
        }
        services = field("service")
        enabled = text(entry, "disabled") != "yes"
        needed = enabled and bool(self._settings.zone_roles(field("from")))
        return ParsedRule(
            name=name,
            action=ACTIONS[text(entry, "action")],
            enabled=enabled,
            from_zones=field("from"),
            to_zones=field("to"),
            source=self._side(device_group, field("source"), text(entry, "negate-source") == "yes", needed),
            destination=self._side(
                device_group, field("destination"), text(entry, "negate-destination") == "yes", needed
            ),
            applications=field("application"),
            expanded_applications=expand_applications(self._scopes, device_group, field("application")),
            default_ports="application-default" in services,
            services=services,
            ports=self._services.expand(device_group, services),
            rule_type=text(entry, "rule-type", "universal"),
            restrictions=restrictions,
            targets=targets if targets["devices"] or targets["tags"] else {},
            location=scope,
            rulebase=phase,
            xpath=self._xpath(scope, phase, "security", name),
            uuid=entry.get("uuid", ""),
            description=text(entry, "description"),
            tags=members(entry, "tag"),
        )

    def nat_rules(self):
        """NAT rules that map a destination to another system, for traffic from outside zones."""
        found = {}
        for device_group in self._scopes.selected:
            for scope, phase, entry in self._entries(device_group, "nat"):
                if text(entry, "disabled") == "yes":
                    continue
                for nat in self._destination_nat(device_group, scope, phase, entry):
                    found.setdefault(nat.identity, nat).applies_to.append(device_group)
        return list(found.values())

    def _destination_nat(self, device_group, scope, phase, entry):
        name = entry.get("name")

        def build(kind, zones, original_names, translated_names, port=""):
            original = self._side(device_group, original_names)
            translated = self._side(device_group, translated_names)
            return NatRule(
                name=name,
                from_zones=zones,
                original=original.addresses,
                translated=translated.addresses,
                kind=kind,
                location=scope,
                rulebase=phase,
                xpath=self._xpath(scope, phase, "nat", name),
                translated_names=translated.names,
                original_chains=[chain_to_list(leaf.chain) for leaf in original.leaves],
                port=port,
                unresolved=[f"{leaf.value}: {leaf.unresolved}" for leaf in original.unresolved + translated.unresolved],
            )

        for tag in ("destination-translation", "dynamic-destination-translation"):
            target = text(entry, f"{tag}/translated-address")
            if target and self._settings.zone_roles(members(entry, "from")):
                port = text(entry, f"{tag}/translated-port")
                yield build(tag, members(entry, "from"), members(entry, "destination"), [target], port)
        static = entry.find("./source-translation/static-ip")
        if static is None or text(static, "bi-directional") != "yes" or not text(static, "translated-address"):
            return
        if self._settings.zone_roles(members(entry, "to")):
            # The implied reverse rule applies to traffic that arrives from the destination zone.
            public = [text(static, "translated-address")]
            yield build("bi-directional source NAT", members(entry, "to"), public, members(entry, "source"))
