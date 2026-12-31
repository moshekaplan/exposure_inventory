"""Panorama device-group hierarchy and the objects visible from each device group.

The XML paths and lookup order are adapted from the CC0-licensed
https://github.com/moshekaplan/palo_alto_firewall_analyzer
"""

from collections import defaultdict

from .loader import FirewallConfigError

SHARED = "shared"
ADDRESS_TYPES = ("address", "address-group", "region", "external-list")
SERVICE_TYPES = ("service", "service-group")
APPLICATION_TYPES = ("application", "application-group", "application-filter")


def members(element, path):
    return [m.text.strip() for m in element.findall(f"{path}/member") if m.text and m.text.strip()]


def text(element, path, default=""):
    return (element.findtext(path) or default).strip()


class Scopes:
    def __init__(self, root, selected=(), ancestors_win=False):
        self.root = root
        self.warnings = []
        self._ancestors_win = ancestors_win
        self._elements = {SHARED: root.find("./shared")}
        for entry in root.findall("./devices/entry/device-group/entry"):
            self._elements[entry.get("name")] = entry
        self.device_groups = [name for name in self._elements if name != SHARED]
        self.parents = self._read_parents()

        unknown = sorted(set(selected) - set(self.device_groups))
        if unknown:
            raise FirewallConfigError(
                f"Unknown device group(s): {', '.join(unknown)}. Available: {', '.join(self.device_groups)}"
            )
        self.selected = [dg for dg in self.device_groups if not selected or dg in selected]
        self._index = {name: self._index_objects(element) for name, element in self._elements.items()}

    def _read_parents(self):
        parents = {}
        hierarchy = self.root.findall("./readonly/devices/entry/device-group/entry")
        if not hierarchy and len(self.device_groups) > 1:
            self.warnings.append(
                "The configuration has no device-group hierarchy (<readonly> section); every device group "
                "is treated as a direct child of 'shared', so inherited rules and objects may be missed."
            )
        for entry in hierarchy:
            parent = text(entry, "parent-dg")
            if parent in self._elements and entry.get("name") in self._elements:
                parents[entry.get("name")] = parent
        for name in self.device_groups:
            parents.setdefault(name, SHARED)
        for name in self.device_groups:
            seen, current = set(), name
            while current != SHARED:
                if current in seen:
                    raise FirewallConfigError(f"Device-group hierarchy contains a loop at '{current}'")
                seen.add(current)
                current = parents[current]
        return parents

    def lineage(self, scope):
        """The scope followed by its ancestors, ending with 'shared'."""
        chain = [scope]
        while chain[-1] != SHARED:
            chain.append(self.parents[chain[-1]])
        return chain

    def element(self, scope):
        return self._elements[scope]

    def xpath(self, scope):
        if scope == SHARED:
            return "/config/shared"
        return f"/config/devices/entry/device-group/entry[@name='{scope}']"

    @staticmethod
    def _index_objects(element):
        index = defaultdict(dict)
        if element is not None:
            for kind in ADDRESS_TYPES + SERVICE_TYPES + APPLICATION_TYPES:
                for entry in element.findall(f"./{kind}/entry"):
                    index[kind][entry.get("name")] = entry
        return index

    def _search_order(self, scope):
        lineage = self.lineage(scope)
        return lineage[::-1] if self._ancestors_win else lineage

    def find(self, scope, name, kinds):
        """Returns (defining scope, kind, element) or None."""
        for candidate in self._search_order(scope):
            for kind in kinds:
                entry = self._index[candidate][kind].get(name)
                if entry is not None:
                    return candidate, kind, entry
        return None

    def visible(self, scope, kind):
        """All objects of a kind visible from a scope, after overrides."""
        result = {}
        for candidate in reversed(self._search_order(scope)):
            for name, entry in self._index[candidate][kind].items():
                result[name] = (candidate, entry)
        return result
