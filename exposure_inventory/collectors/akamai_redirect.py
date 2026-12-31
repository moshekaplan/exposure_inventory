"""Finds Akamai property rules that send every outside visitor of a hostname to another site.

A redirect counts only if it certainly applies: each condition on the way to it must be recognized and
must hold for all outside visitors, all paths and all protocols.
"""

from fnmatch import fnmatchcase
from urllib.parse import urlsplit

from ..netset import RFC1918, IPSet
from ..resolver import normalize

EVERYONE = "everyone"
OUTSIDERS = "everyone outside the trusted range"
FORWARDED_NOTE = "The rule trusts the X-Forwarded-For header for client addresses, which visitors may be able to forge"


def find(rule, substitute, include, path=(), conditions=(), prefix=""):
    """Yields the redirect behaviors in evaluation order, each with all the conditions that lead to it.

    `include(id)` returns the name and rule tree of an include, which inherits the conditions around it.
    """
    path = (*path, rule.get("name", ""))
    if rule.get("criteria"):
        block = {"match": rule.get("criteriaMustSatisfy") or "all", "criteria": rule["criteria"]}
        conditions = (*conditions, block)
    for behavior in rule.get("behaviors", []):
        name, options = behavior.get("name"), behavior.get("options", {})
        if name == "include":
            include_name, tree = include(str(options.get("id", "")).removeprefix("inc_"))
            yield from find(tree, substitute, include, (), conditions, f"include {include_name}: ")
        elif name in ("redirect", "redirectplus", "edgeRedirector"):
            yield {
                "rule": prefix + " > ".join(path),
                "behavior": name,
                "enabled": options.get("enabled", True),
                "options": {k: substitute(v) if isinstance(v, str) else v for k, v in options.items()},
                "conditions": list(conditions),
            }
    for child in rule.get("children", []):
        yield from find(child, substitute, include, path, conditions, prefix)


def forced(redirects, host, trusted):
    """Returns {destination, audience, rule, note} if outsiders can only get a redirect to another site, or None."""
    result, by = None, ""
    for redirect in redirects:
        name = redirect["behavior"]
        if name == "edgeRedirector":
            continue  # Its redirects are in a Cloudlet policy, not in the property.
        if not redirect["enabled"]:
            if name == by:
                result = None  # It may turn the earlier redirect off again.
            continue
        applies = _always(redirect["conditions"], host, trusted)
        if applies is None:
            continue  # At most, some visitors get a different redirect.
        destination = _destination(redirect, host)
        if not destination or destination == host:
            result = None
            continue
        audience, note = applies
        if result and result["audience"] == EVERYONE:
            audience, note = EVERYONE, ""
        result, by = {"destination": destination, "audience": audience, "rule": redirect["rule"], "note": note}, name
    return result


def _destination(redirect, host):
    """The hostname visitors are sent to, or '' if it is the same or not known."""
    options = redirect["options"]
    if redirect["behavior"] == "redirectplus":
        try:
            name = urlsplit(options.get("destination") or "").hostname or ""
        except ValueError:
            name = ""
    else:
        kind = options.get("destinationHostname")
        if kind == "OTHER":
            name = options.get("destinationHostnameOther") or ""
        elif kind == "SUBDOMAIN" and options.get("destinationHostnameSubdomain"):
            name = f"{options['destinationHostnameSubdomain']}.{host}"
        elif kind == "SIBLING" and options.get("destinationHostnameSibling") and "." in host:
            name = f"{options['destinationHostnameSibling']}.{host.split('.', 1)[1]}"
        else:
            name = ""
    return "" if "{{" in name else normalize(name)


def _always(blocks, host, trusted):
    """(audience, note) if the conditions hold for every outsider, or None if that is not certain."""
    audience, notes = EVERYONE, []
    for block in blocks:
        results = [_criterion(c, host, trusted) for c in block["criteria"]]
        certain = [r for r in results if r]
        if block["match"] == "any":
            certain = sorted(certain, key=lambda r: r[0] != EVERYONE)[:1]
        elif len(certain) < len(results):
            certain = []
        if not certain:
            return None
        if any(r[0] != EVERYONE for r in certain):
            audience = OUTSIDERS
        notes += [r[1] for r in certain if r[1]]
    return audience, "; ".join(dict.fromkeys(notes))


def _criterion(criterion, host, trusted):
    options = criterion.get("options", {})
    operator, values = options.get("matchOperator", ""), options.get("values") or []
    kind = criterion.get("name")
    if kind == "clientIp":
        try:
            listed = IPSet.parse(*values)
        except ValueError:
            return None
        inside = trusted | RFC1918
        if operator == "IS_NOT_ONE_OF":
            holds = listed.issubset(inside)
        else:
            holds = operator == "IS_ONE_OF" and (IPSet.everything() - inside).issubset(listed)
        return (OUTSIDERS, FORWARDED_NOTE if options.get("useHeaders") is False else "") if holds else None
    if kind == "hostname":
        names = [normalize(v) for v in values]
        if operator == "IS_ONE_OF":
            holds = any(fnmatchcase(host, name) for name in names)
        else:
            # A wildcard hostname such as *.example.com also stands for the names it covers.
            overlap = any(fnmatchcase(host, name) or fnmatchcase(name, host) for name in names)
            holds = operator == "IS_NOT_ONE_OF" and not overlap
    elif kind == "path":
        holds = operator == "MATCHES_ONE_OF" and bool({"/*", "*"} & set(values))
    elif kind == "requestType":
        holds = operator == "IS" and options.get("value") == "CLIENT_REQ"
    else:
        holds = False
    return (EVERYONE, "") if holds else None
