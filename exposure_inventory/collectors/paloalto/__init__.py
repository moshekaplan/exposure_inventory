"""Reads a Panorama configuration and returns everything relevant to outside exposure."""

from dataclasses import dataclass, field

from . import device_services, loader
from .loader import FirewallConfigError
from .objects import AddressExpander, ServiceExpander
from .rules import RuleReader
from .scopes import Scopes

__all__ = ["FirewallConfigError", "FirewallData", "collect"]


@dataclass
class FirewallData:
    rules: list = field(default_factory=list)
    nat_rules: list = field(default_factory=list)
    device_services: list = field(default_factory=list)
    private_paths: dict = field(default_factory=dict)
    unchecked_zones: set = field(default_factory=set)
    source: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)


def collect(config, resolver):
    root, source = loader.load(config.firewall)
    scopes = Scopes(root, config.firewall.device_groups, config.firewall.ancestor_objects_take_precedence)
    addresses = AddressExpander(scopes, resolver)
    resolver.prefetch(addresses.fqdns())
    reader = RuleReader(scopes, addresses, ServiceExpander(scopes), config)
    data = FirewallData(rules=reader.security_rules(), nat_rules=reader.nat_rules(), source=source,
                        warnings=scopes.warnings)
    source["device_groups"] = scopes.selected

    zones = config.firewall.external_zones + config.firewall.partner_zones
    data.device_services = device_services.collect(root, set(zones), data.warnings)
    data.private_paths, data.unchecked_zones = device_services.private_paths(root, set(config.firewall.external_zones))
    for zone in zones:
        if zone not in reader.zones_seen:
            similar = [z for z in sorted(reader.zones_seen) if z.lower() == zone.lower()]
            hint = f" Did you mean '{similar[0]}'? Zone names are case-sensitive." if similar else ""
            data.warnings.append(f"Zone '{zone}' is not used by any security rule.{hint}")
    return data
