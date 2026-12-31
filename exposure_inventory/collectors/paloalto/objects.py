"""Expansion of rule members into addresses and ports, keeping every step as evidence."""

import re
from dataclasses import dataclass, replace
from typing import ClassVar

from ...netset import IPSet
from .scopes import ADDRESS_TYPES, SERVICE_TYPES, members, text

EMPTY = IPSet()


@dataclass(frozen=True)
class Leaf:
    """One end point of an expansion.

    `unresolved` explains why the addresses are unknown or incomplete.
    `external` marks sources known to be public even though their addresses are not listed.
    """

    kind: str
    value: str
    addresses: IPSet = EMPTY
    chain: tuple = ()
    unresolved: str = ""
    external: bool = False
    tags: tuple = ()


def step(kind, name, scope="", detail=""):
    return {k: v for k, v in (("type", kind), ("name", name), ("scope", scope), ("detail", detail)) if v}


def _freeze(item):
    return tuple(sorted(item.items()))


def chain_to_list(chain):
    return [dict(item) for item in chain]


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


class AddressExpander:
    def __init__(self, scopes, resolver):
        self._scopes = scopes
        self._resolver = resolver
        self._cache = {}

    def fqdns(self):
        """Every FQDN defined in the configuration, so lookups can be done in parallel."""
        names = []
        for scope in ["shared"] + self._scopes.device_groups:
            for _, entry in self._scopes.visible(scope, "address").values():
                if text(entry, "fqdn"):
                    names.append(text(entry, "fqdn"))
        return names

    def expand(self, scope, name):
        """Returns the leaves for a rule member, as seen from a device group."""
        key = (scope, name)
        if key not in self._cache:
            self._cache[key] = self._expand(scope, name, ())
        return self._cache[key]

    def _expand(self, scope, name, active):
        if name == "any":
            return (Leaf("any", "any", IPSet.everything(), (_freeze(step("any", "any")),)),)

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
                chain=(_freeze(step("external-list", name, origin, list_type)),),
                unresolved="External dynamic list contents are not in the configuration",
            ),
        )

    def _literal(self, name):
        try:
            return Leaf("literal", name, IPSet.parse(name), (_freeze(step("literal", name)),))
        except ValueError:
            pass
        if re.fullmatch(r"[A-Z0-9]{2}", name):
            return Leaf(
                "region",
                name,
                chain=(_freeze(step("predefined-region", name)),),
                external=True,
                unresolved="Addresses of predefined regions are not in the configuration",
            )
        return Leaf(
            "unknown",
            name,
            chain=(_freeze(step("unknown", name)),),
            unresolved="Object is not defined in the configuration (it may be a built-in list)",
        )

    def _address(self, scope, name, entry):
        tags = tuple(members(entry, "tag"))
        for kind in ("ip-netmask", "ip-range"):
            value = text(entry, kind)
            if value:
                chain = (_freeze(step("address", name, scope, value)),)
                try:
                    return Leaf(kind, value, IPSet.parse(value), chain, tags=tags)
                except ValueError:
                    return Leaf(kind, value, chain=chain, tags=tags, unresolved="Invalid or variable address")
        fqdn = text(entry, "fqdn")
        if fqdn:
            result = self._resolver.resolve(fqdn)
            detail = ", ".join(result.addresses) or result.detail or result.status
            chain = (
                _freeze(step("address", name, scope, fqdn)),
                _freeze(
                    step(
                        "fqdn", result.name, detail=f"{detail} (via {result.resolver or 'DNS'} at {result.resolved_at})"
                    )
                ),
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
            chain=(_freeze(step("address", name, scope, wildcard)),),
            tags=tags,
            unresolved="Wildcard masks are not expanded" if wildcard else "Unsupported address type",
        )

    def _region(self, scope, name, entry):
        head = _freeze(step("region", name, scope))
        leaves = []
        for value in members(entry, "address"):
            leaf = self._literal(value)
            leaves.append(replace(leaf, chain=(head,) + leaf.chain))
        return tuple(leaves) or (Leaf("region", name, chain=(head,), unresolved="Region defines no addresses"),)

    def _group(self, scope, origin, name, entry, active):
        filter_text = text(entry, "dynamic/filter")
        head = _freeze(step("dynamic-address-group" if filter_text else "address-group", name, origin, filter_text))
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
