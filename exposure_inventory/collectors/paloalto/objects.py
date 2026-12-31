"""Expansion of rule members into addresses and ports, keeping every step as evidence."""

import ipaddress
import re
from dataclasses import replace
from typing import ClassVar

from ...models import Leaf, step
from ...netset import IPSet
from .scopes import ADDRESS_TYPES, APPLICATION_TYPES, SERVICE_TYPES, members, text


class TagFilterError(ValueError):
    pass


_TOKEN = re.compile(r"\s*(?:(\()|(\))|'([^']*)'|\"([^\"]*)\"|([^\s()'\"]+))")


def evaluate_tag_filter(expression, tags):
    """Evaluates a dynamic address group filter such as "'web' and ('dmz' or 'edge')"."""
    tokens, position, expression = [], 0, expression.strip()
    while position < len(expression):
        match = _TOKEN.match(expression, position)
        if not match:
            raise TagFilterError(f"Cannot parse tag filter: {expression}")
        position = match.end()
        opening, closing, single, double, bare = match.groups()
        if opening or closing:
            tokens.append(opening or closing)
        elif bare and bare.lower() in ("and", "or"):
            tokens.append(bare.lower())
        elif bare and bare.lower() == "not":
            raise TagFilterError("Tag filter uses 'not', which is not supported")
        else:
            tokens.append(("tag", next(v for v in (single, double, bare) if v is not None)))

    def parse_or(index):
        value, index = parse_and(index)
        while index < len(tokens) and tokens[index] == "or":
            right, index = parse_and(index + 1)
            value = value or right
        return value, index

    def parse_and(index):
        value, index = parse_term(index)
        while index < len(tokens) and tokens[index] == "and":
            right, index = parse_term(index + 1)
            value = value and right
        return value, index

    def parse_term(index):
        if index >= len(tokens):
            raise TagFilterError(f"Incomplete tag filter: {expression}")
        token = tokens[index]
        if token == "(":  # noqa: S105
            value, index = parse_or(index + 1)
            if index >= len(tokens) or tokens[index] != ")":
                raise TagFilterError(f"Unbalanced parentheses in tag filter: {expression}")
            return value, index + 1
        if isinstance(token, tuple):
            return token[1] in tags, index + 1
        raise TagFilterError(f"Cannot parse tag filter: {expression}")

    value, end = parse_or(0)
    if end != len(tokens):
        raise TagFilterError(f"Cannot parse tag filter: {expression}")
    return value


def widened(value):
    """The whole range if a value such as 10.1.2.3/16 looks like one address but matches a range, or ''."""
    try:
        interface = ipaddress.ip_interface(value)
    except ValueError:
        return ""
    return "" if interface.ip == interface.network.network_address else str(interface.network)


class AddressExpander:
    def __init__(self, scopes, resolver):
        self._scopes = scopes
        self._resolver = resolver
        self._cache = {}
        self.warnings = {}

    def expand(self, scope, name):
        """Returns the leaves for a rule member, as seen from a device group."""
        key = (scope, name)
        if key not in self._cache:
            self._cache[key] = self._expand(scope, name, ())
        return self._cache[key]

    def _expand(self, scope, name, active):
        if name == "any":
            return (
                Leaf(
                    "any",
                    "any",
                    IPSet.everything(),
                    (step("any", "any"),),
                ),
            )

        found = self._scopes.find(scope, name, ADDRESS_TYPES)
        if found is None:
            return (self._literal(name),)
        origin, kind, entry = found
        if kind == "address":
            return (self._address(origin, name, entry),)
        if kind == "address-group":
            return self._group(scope, origin, name, entry, active)
        if kind == "region":
            return self._region(origin, name, entry)
        list_type = next((child.tag for child in entry.findall("./type/*")), "")
        # URL and domain lists cannot be used as addresses, but an unexpected type is still unknown.
        return (
            Leaf(
                "external-list",
                name,
                chain=(step("external-list", name, origin, list_type),),
                unresolved="External dynamic list contents are not in the configuration",
            ),
        )

    def _detail(self, name, value):
        network = widened(value)
        if not network:
            return value
        self.warnings[name] = (
            f"Address '{name}' is written as {value}, which matches all of {network}. "
            f"If a single address is meant, change it to {value.split('/')[0]}."
        )
        return f"{value}, which matches all of {network}"

    def _literal(self, name):
        try:
            return Leaf("literal", name, IPSet.parse(name), (step("literal", name, detail=self._detail(name, name)),))
        except ValueError:
            pass
        if re.fullmatch(r"[A-Z0-9]{2}", name):
            return Leaf(
                "region",
                name,
                chain=(step("predefined-region", name),),
                external=True,
                unresolved="Addresses of predefined regions are not in the configuration",
            )
        return Leaf(
            "unknown",
            name,
            chain=(step("unknown", name),),
            unresolved="Object is not defined in the configuration (it may be a built-in list)",
        )

    def _address(self, scope, name, entry):
        tags = tuple(members(entry, "tag"))
        for kind in ("ip-netmask", "ip-range"):
            value = text(entry, kind)
            if value:
                chain = (step("address", name, scope, self._detail(name, value)),)
                try:
                    return Leaf(kind, value, IPSet.parse(value), chain, tags=tags)
                except ValueError:
                    return Leaf(kind, value, chain=chain, tags=tags, unresolved="Invalid or variable address")
        fqdn = text(entry, "fqdn")
        if fqdn:
            result = self._resolver.resolve(fqdn)
            detail = ", ".join(result.addresses) or result.detail or result.status
            chain = (
                step("address", name, scope, fqdn),
                step("fqdn", result.name, detail=f"{detail} (via {result.resolver or 'DNS'} at {result.resolved_at})"),
            )
            return Leaf(
                "fqdn",
                result.name,
                IPSet.parse(*result.addresses),
                chain,
                tags=tags,
                unresolved="" if result.status == "ok" else f"DNS lookup: {result.detail or result.status}",
            )
        wildcard = text(entry, "ip-wildcard")
        return Leaf(
            "ip-wildcard",
            wildcard or name,
            chain=(step("address", name, scope, wildcard),),
            tags=tags,
            unresolved="Wildcard masks are not expanded" if wildcard else "Unsupported address type",
        )

    def _region(self, scope, name, entry):
        """Regions always count as outside, even if the addresses listed here are all trusted."""
        head = step("region", name, scope)
        leaves = []
        for value in members(entry, "address"):
            leaf = self._literal(value)
            leaves.append(replace(leaf, chain=(head,) + leaf.chain, external=True))
        return tuple(leaves) or (
            Leaf("region", name, chain=(head,), unresolved="Region defines no addresses", external=True),
        )

    def _group(self, scope, origin, name, entry, active):
        filter_text = text(entry, "dynamic/filter")
        head = step("dynamic-address-group" if filter_text else "address-group", name, origin, filter_text)
        if name in active:
            return (Leaf("address-group", name, chain=(head,), unresolved="Address group contains itself"),)

        leaves = []
        if filter_text:
            reason = "Members registered at runtime are not in the configuration"
            try:
                for child, (_, address) in sorted(self._scopes.visible(scope, "address").items()):
                    if evaluate_tag_filter(filter_text, set(members(address, "tag"))):
                        leaves += self._expand(scope, child, active + (name,))
            except TagFilterError as exc:
                reason = str(exc)
            leaves.append(Leaf("dynamic-address-group", name, unresolved=reason))
        else:
            for child in members(entry, "static"):
                leaves += self._expand(scope, child, active + (name,))
            if not leaves:
                leaves.append(Leaf("address-group", name, unresolved="Address group is empty"))
        tags = tuple(members(entry, "tag"))
        return tuple(
            replace(leaf, chain=(head,) + leaf.chain, tags=tuple(dict.fromkeys(leaf.tags + tags))) for leaf in leaves
        )


def expand_applications(scopes, scope, names):
    """The applications in groups. Filters are only labeled, as they select from a list that is not in the export."""
    result, pending, seen = [], list(names)[::-1], set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        found = scopes.find(scope, name, APPLICATION_TYPES)
        kind = found[1] if found else "application"
        if kind == "application-group":
            pending += members(found[2], "members")[::-1]
        else:
            result.append(f"{name} (application filter)" if kind == "application-filter" else name)
    return result


class ServiceExpander:
    BUILT_IN: ClassVar = {
        "service-http": [("tcp", 80, 80), ("tcp", 8080, 8080)],
        "service-https": [("tcp", 443, 443)],
    }

    def __init__(self, scopes):
        self._scopes = scopes

    def expand(self, scope, names):
        """Returns sorted (protocol, first port, last port) tuples; 'any' gives no ports."""
        ports, pending, seen = set(), list(names), set()
        while pending:
            name = pending.pop()
            if name in seen:
                continue
            seen.add(name)
            found = self._scopes.find(scope, name, SERVICE_TYPES)
            if found is None:
                ports.update(self.BUILT_IN.get(name, ()))
                continue
            _, kind, entry = found
            if kind == "service-group":
                pending += members(entry, "members")
                continue
            for protocol in ("tcp", "udp", "sctp"):
                for part in text(entry, f"protocol/{protocol}/port").split(","):
                    first, _, last = part.strip().partition("-")
                    if first.isdigit() and (not last or last.isdigit()):
                        ports.add((protocol, int(first), int(last or first)))
        return sorted(ports)
