"""Services offered by the firewall itself on outside interfaces.

GlobalProtect, IKE and management access are configured in Panorama templates and are normally
admitted by the built-in intrazone rule, so they never show up as explicit security rules.
"""

import contextlib
from dataclasses import dataclass, field

from ...netset import RFC1918, IPSet
from .rules import evidence_id
from .scopes import members, text

MANAGEMENT = (
    "https",
    "ssh",
    "http",
    "telnet",
    "snmp",
    "http-ocsp",
    "userid-service",
    "userid-syslog-listener-ssl",
    "userid-syslog-listener-udp",
    "response-pages",
)
IGNORED_MANAGEMENT = ("response-pages", "http-ocsp")


@dataclass
class DeviceService:
    id: str
    service: str
    name: str
    template: str
    xpath: str
    interface: str
    zone: str
    addresses: IPSet
    address_text: list
    permitted: IPSet = field(default_factory=IPSet.everything)
    permitted_text: list = field(default_factory=lambda: ["any"])

    def to_evidence(self):
        return {
            "id": self.id,
            "service": self.service,
            "name": self.name,
            "template": self.template,
            "xpath": self.xpath,
            "interface": self.interface,
            "zone": self.zone,
            "addresses": self.address_text,
            "permitted_sources": self.permitted_text,
        }


def _units(root):
    """Templates grouped by stack, because the settings of a stack may be spread over its templates."""
    templates = {}
    for kind in ("template", "template-stack"):
        for entry in root.findall(f"./devices/entry/{kind}/entry"):
            templates[(kind, entry.get("name"))] = entry

    units, stacked = [], set()
    for (kind, name), entry in templates.items():
        if kind == "template-stack":
            names = [("template", t) for t in members(entry, "templates") if ("template", t) in templates]
            stacked.update(names)
            units.append([(kind, name)] + names)
    units += [[key] for key in templates if key[0] == "template" and key not in stacked]
    return [[(key, templates[key]) for key in unit] for unit in units]


def collect(root, zones, warnings):
    """Finds firewall services on interfaces that belong to the given zones."""
    found = {}
    for unit in _units(root):
        for service in _collect_unit(unit, zones, warnings):
            found.setdefault(service.id, service)
    return list(found.values())


def private_paths(root, zones):
    """Explains how private destinations could be reached from a zone without the internet routing them.

    Returns ({zone: [reasons]}, zones whose interfaces could not be checked).
    """
    paths, checked = {}, set()
    for unit in _units(root):
        variables, zone_of, interfaces, _ = _read_unit(unit)
        for _, entry in unit:
            for zone in entry.findall("./config/devices/entry/vsys/entry/zone/entry"):
                if zone.get("name") in zones and members(zone, "network/virtual-wire"):
                    checked.add(zone.get("name"))
                    paths.setdefault(zone.get("name"), []).append("uses virtual wire, so NAT may happen upstream")
        for interface, zone in zone_of.items():
            if zone not in zones:
                continue
            if interface.split(".")[0] == "tunnel":
                checked.add(zone)
                paths.setdefault(zone, []).append(f"contains the tunnel interface {interface}")
                continue
            element = interfaces.get(interface)
            if element is None:
                continue
            if element.find("./dhcp-client") is not None and text(element, "dhcp-client/enable") != "no":
                checked.add(zone)
                paths.setdefault(zone, []).append(f"has a dynamic address on {interface}, so NAT may happen upstream")
            for entry in element.findall("./ip/entry"):
                value = variables.get(entry.get("name"), entry.get("name"))
                try:
                    address = IPSet.parse(value.split("/")[0])
                except ValueError:
                    continue
                checked.add(zone)
                if address.issubset(RFC1918):
                    paths.setdefault(zone, []).append(
                        f"has the private address {value} on {interface}, so NAT may happen upstream"
                    )
    return {z: list(dict.fromkeys(r)) for z, r in paths.items()}, set(zones) - checked


def _read_unit(unit):
    variables, zone_of, interfaces, profiles = {}, {}, {}, {}
    for _, entry in reversed(unit):
        for variable in entry.findall("./variable/entry"):
            value = next((v.text for v in variable.findall("./type/*") if v.text), "")
            variables[variable.get("name")] = value.strip()
        for device in entry.findall("./config/devices/entry"):
            for zone in device.findall("./vsys/entry/zone/entry"):
                for interface in members(zone, "network/layer3"):
                    zone_of[interface] = zone.get("name")
            for family in ("ethernet", "aggregate-ethernet"):
                for item in device.findall(f"./network/interface/{family}/entry"):
                    layer3 = item.find("./layer3")
                    if layer3 is not None:
                        interfaces[item.get("name")] = layer3
                        for unit_entry in layer3.findall("./units/entry"):
                            interfaces[unit_entry.get("name")] = unit_entry
            for family in ("loopback", "tunnel", "vlan"):
                for item in device.findall(f"./network/interface/{family}/units/entry"):
                    interfaces[item.get("name")] = item
            for profile in device.findall("./network/profiles/interface-management-profile/entry"):
                profiles[profile.get("name")] = profile
    return variables, zone_of, interfaces, profiles


def _collect_unit(unit, zones, warnings):
    variables, zone_of, interfaces, profiles = _read_unit(unit)

    def addresses(values):
        parsed, shown = IPSet(), []
        for value in values:
            actual = variables.get(value, value)
            shown.append(value if actual == value else f"{value} = {actual}")
            with contextlib.suppress(ValueError):
                # An interface address such as 198.51.100.1/24 means one host, not the subnet.
                parsed = parsed | IPSet.parse(actual.split("/")[0])
        return parsed, shown

    def interface_addresses(name):
        element = interfaces.get(name)
        if element is None:
            return []
        values = [e.get("name") for e in element.findall("./ip/entry")]
        return values + [e.get("name") for e in element.findall("./ipv6/address/entry")]

    def build(key, service, name, xpath, interface, explicit=(), **extra):
        parsed, shown = addresses(list(explicit) or interface_addresses(interface))
        if not parsed:
            warnings.append(
                f"{service} '{name}' on {interface} ({key[1]}): address is dynamic or not in the "
                "template, so it cannot be matched to DNS records."
            )
        return DeviceService(
            evidence_id("device", key[1], service, name, interface),
            service,
            name,
            key[1],
            f"/config/devices/entry/{key[0]}/entry[@name='{key[1]}']/config/devices/entry/{xpath}",
            interface,
            zone_of[interface],
            parsed,
            shown,
            **extra,
        )

    for key, entry in unit:
        for device in entry.findall("./config/devices/entry"):
            locations = []
            for kind, label in (("portal", "GlobalProtect portal"), ("gateway", "GlobalProtect gateway")):
                tag = f"global-protect-{kind}"
                for item in device.findall(f"./vsys/entry/global-protect/{tag}/entry"):
                    locations.append(
                        (label, item, f"vsys/entry/global-protect/{tag}/entry[@name='{item.get('name')}']")
                    )
            for item in device.findall("./network/ike/gateway/entry"):
                if text(item, "disabled") != "yes":
                    locations.append(
                        ("IPsec VPN (IKE)", item, f"network/ike/gateway/entry[@name='{item.get('name')}']")
                    )
            for label, item, xpath in locations:
                local = item.find(".//local-address")
                interface = "" if local is None else text(local, "interface")
                if zone_of.get(interface) in zones:
                    explicit = [
                        v
                        for v in (
                            text(local, "ip/ipv4"),
                            text(local, "ip/ipv6"),
                            text(local, "ip"),
                            text(local, "floating-ip/ipv4"),
                        )
                        if v
                    ]
                    yield build(key, label, item.get("name"), xpath, interface, explicit)

    for interface, element in interfaces.items():
        profile = profiles.get(text(element, "interface-management-profile"))
        if profile is None or zone_of.get(interface) not in zones:
            continue
        enabled = [s for s in MANAGEMENT if s not in IGNORED_MANAGEMENT and text(profile, s) == "yes"]
        if not enabled:
            continue
        permitted = [e.get("name") for e in profile.findall("./permitted-ip/entry")]
        extra = {}
        if permitted:
            allowed, complete = IPSet(), True
            for value in permitted:
                try:
                    allowed = allowed | IPSet.parse(variables.get(value, value))
                except ValueError:
                    complete = False
            extra = {"permitted": allowed if complete else IPSet.everything(), "permitted_text": permitted}
        key = next(
            k
            for k, e in unit
            if any(
                p is profile
                for p in e.findall("./config/devices/entry/network/profiles/interface-management-profile/entry")
            )
        )
        yield build(
            key,
            f"Firewall management ({', '.join(enabled)})",
            profile.get("name"),
            f"network/profiles/interface-management-profile/entry[@name='{profile.get('name')}']",
            interface,
            **extra,
        )
