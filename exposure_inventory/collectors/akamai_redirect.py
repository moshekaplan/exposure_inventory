"""Finds Akamai property rules that send every outside visitor of a hostname to another site.

The rules are followed in order, as Akamai does, for a visitor from outside the trusted range. A condition
is true or false only if that is certain for all such visitors, paths and protocols, and unknown otherwise.
"""

import re
import xml.etree.ElementTree as ET
from fnmatch import fnmatchcase
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from ..netset import RFC1918, IPSet
from ..resolver import normalize

EVERYONE = "everyone"
OUTSIDERS = "everyone outside the trusted range"
FORWARDED_NOTE = "The rule trusts the X-Forwarded-For header for client addresses, which visitors may be able to forge"
REDIRECTS = ("redirect", "redirectplus", "edgeRedirector")
_BOOLEANS = {"true": True, "yes": True, "1": True, "false": False, "no": False, "0": False}
_USER_VARIABLE = re.compile(r"\{\{\s*user\.(\w+)\s*\}\}")


class Known(NamedTuple):
    """A value for outside visitors (None if unknown), and whether trusted visitors may get another one."""

    value: Any
    by_address: bool = False
    note: str = ""


UNKNOWN = Known(None)


def steps(rule, include, path=(), conditions=(), prefix=""):
    """Yields the behaviors that matter in evaluation order, each with all the conditions that lead to it.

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
            yield from steps(tree, include, (), conditions, f"include {include_name}: ")
        elif name == "setVariable" or name in REDIRECTS:
            yield {
                "rule": prefix + " > ".join(path),
                "behavior": name,
                "enabled": options.get("enabled", True),
                "options": options,
                "conditions": list(conditions),
            }
    for child in rule.get("children", []):
        yield from steps(child, include, path, conditions, prefix)


def list_names(found):
    """The 'list-names' attributes in advanced matches, each of which can name several network lists."""
    names = {}
    for options in _advanced_matches(found):
        for _, attributes in _elements(options) or []:
            if "list-names" in attributes:
                names[attributes["list-names"]] = True
    return list(names)


def _advanced_matches(found):
    for step in found:
        for block in step["conditions"]:
            for criterion in block["criteria"]:
                if criterion.get("name") == "matchAdvanced":
                    yield criterion.get("options", {})


def forced(found, variables, host, trusted, lists):
    """Returns {destination, audience, rule, note} if outsiders can only get a redirect to another site, or None.

    `lists` has the addresses for each result of `list_names` that could be read.
    """
    result, by = None, ""
    values = {_variable(name): Known(value) for name, value in variables.items()}
    for step in found:
        name, options = step["behavior"], step["options"]
        if name == "edgeRedirector":
            continue  # Its redirects are in a Cloudlet policy, not in the property.
        applies = _all(_block(block, host, trusted, values, lists) for block in step["conditions"])
        if name == "setVariable":
            _set(values, options, applies)
        elif not step["enabled"]:
            if name != by or not result:
                continue
            if applies.value is not False:
                result = None  # It may turn the earlier redirect off again.
            elif applies.by_address:
                result.update(audience=OUTSIDERS, note=result["note"] or applies.note)
        elif applies.value:
            destination = _destination(name, options, host, values)
            if not destination or destination == host:
                result = None
                continue
            everyone = not applies.by_address or (result and result["audience"] == EVERYONE)
            result, by = (
                {
                    "destination": destination,
                    "audience": EVERYONE if everyone else OUTSIDERS,
                    "rule": step["rule"],
                    "note": "" if everyone else applies.note,
                },
                name,
            )
    return result


def also_admitted(found, variables, host, trusted, lists):
    """The addresses that keep a site from counting as redirected, if they are all that does."""
    listed = IPSet()
    for name in list_names(found):
        listed = listed | lists.get(name, IPSet())
    for step in found:
        for block in step["conditions"]:
            for criterion in block["criteria"]:
                if criterion.get("name") == "clientIp":
                    try:
                        listed = listed | IPSet.parse(*criterion.get("options", {}).get("values") or [])
                    except ValueError:
                        return IPSet()
    extra = listed - trusted - RFC1918
    if not extra or listed.covers_a_whole_family():
        return IPSet()
    return extra if forced(found, variables, host, trusted | listed, lists) else IPSet()


def not_understood(found, variables, host, trusted, lists):
    """What is unclear about the advanced matches of redirects to another site."""
    values = {_variable(name): Known(value) for name, value in variables.items()}
    problems = {}
    for step in found:
        if step["behavior"] not in ("redirect", "redirectplus") or not step["enabled"]:
            continue
        if _destination(step["behavior"], step["options"], host, values) not in ("", host):
            problems.update((_advanced(o, trusted, lists)[1], True) for o in _advanced_matches([step]))
    return [p for p in problems if p]


def _variable(name):
    return str(name).strip().upper().removeprefix("USER.").removeprefix("PMUSER_")


def _set(values, options, applies):
    name = _variable(options.get("variableName", ""))
    old = values.get(name, UNKNOWN)
    if applies.value is False:
        new = old
    else:
        literal = options.get("valueSource") == "EXPRESSION" and options.get("transform") in (None, "", "NONE")
        new = _fill(options.get("variableValue") or "", values) if literal else UNKNOWN
        if applies.value is None and new.value != old.value:
            new = UNKNOWN
    values[name] = Known(
        new.value, new.by_address or applies.by_address or old.by_address, new.note or applies.note or old.note
    )


def _fill(text, values):
    """Replaces the user's variables in a text. The result is unknown if one of them is, or a built-in one is used."""
    used = [values.get(_variable(name), UNKNOWN) for name in _USER_VARIABLE.findall(text)]
    if any(v.value is None for v in used):
        return UNKNOWN
    filled = _USER_VARIABLE.sub(lambda m: values[_variable(m.group(1))].value, text)
    if "{{" in filled:
        return UNKNOWN
    return Known(filled, any(v.by_address for v in used), next((v.note for v in used if v.note), ""))


def _destination(behavior, options, host, values):
    """The hostname visitors are sent to, or '' if it is the same or not known."""

    def option(name):
        return _fill(options.get(name) or "", values).value or ""

    if behavior == "redirectplus":
        # Variables are often used for the path, so only the part with the hostname has to be known.
        start = re.match(r"(?:https?:)?//[^/?#]*", options.get("destination") or "", re.IGNORECASE)
        try:
            return normalize(urlsplit(_fill(start.group(), values).value or "").hostname or "") if start else ""
        except ValueError:
            return ""
    kind = options.get("destinationHostname")
    if kind == "OTHER":
        return normalize(option("destinationHostnameOther"))
    if kind == "SUBDOMAIN" and option("destinationHostnameSubdomain"):
        return normalize(f"{option('destinationHostnameSubdomain')}.{host}")
    if kind == "SIBLING" and option("destinationHostnameSibling") and "." in host:
        return normalize(f"{option('destinationHostnameSibling')}.{host.split('.', 1)[1]}")
    return ""


def _all(items):
    return _combine(items, False)


def _combine(items, decisive):
    """'All' (decisive: False) or 'any' (decisive: True) of several conditions."""
    items = list(items)
    # Prefer a reason that applies to trusted visitors as well.
    deciding = sorted((i for i in items if i.value is decisive), key=lambda i: i.by_address)
    if deciding:
        return deciding[0]
    if any(i.value is None for i in items):
        return UNKNOWN
    notes = dict.fromkeys(i.note for i in items if i.note)
    return Known(not decisive, any(i.by_address for i in items), "; ".join(notes))


def _block(block, host, trusted, values, lists):
    results = [_criterion(c, host, trusted, values, lists) for c in block["criteria"]]
    return _combine(results, block["match"] == "any")


def _criterion(criterion, host, trusted, values, lists):
    kind, options = criterion.get("name"), criterion.get("options", {})
    if kind == "matchAdvanced":
        return _advanced(options, trusted | RFC1918, lists)[0]
    operator, listed = options.get("matchOperator", ""), options.get("values") or []
    # The result is that of the positive operator, reversed below for the negative one.
    negative = operator in ("IS_NOT", "IS_NOT_ONE_OF", "IS_NOT_EMPTY", "DOES_NOT_MATCH_ONE_OF")
    if not negative and operator not in ("IS", "IS_ONE_OF", "IS_EMPTY", "MATCHES_ONE_OF"):
        return UNKNOWN
    result = UNKNOWN
    if kind == "clientIp":
        result = _client_address(listed, options, trusted | RFC1918)
    elif kind == "hostname":
        names = [normalize(v) for v in listed]
        if any(fnmatchcase(host, name) for name in names):
            result = Known(True)
        # A wildcard hostname such as *.example.com also stands for the names it covers.
        elif not any("{{" in name or fnmatchcase(name, host) for name in names):
            result = Known(False)
    elif kind == "path" and {"/*", "*"} & set(listed):
        result = Known(True)
    elif kind == "requestType":
        result = Known(options.get("value") == "CLIENT_REQ")
    elif kind == "matchVariable":
        result = _match_variable(operator, options, values)
    return result if result.value is None or not negative else result._replace(value=not result.value)


def _client_address(listed, options, inside):
    try:
        addresses = IPSet.parse(*listed)
    except ValueError:
        return UNKNOWN
    return _membership(addresses, inside, FORWARDED_NOTE if options.get("useHeaders") is False else "")


def _membership(addresses, inside, note):
    """Whether outsiders are in a list of addresses."""
    if addresses.issubset(inside):
        return Known(False, True, note)
    if (IPSet.everything() - inside).issubset(addresses):
        return Known(True, True, note)
    return UNKNOWN


def _elements(options):
    """The (tag, attributes) of the elements an advanced match puts around its rule, or None if it is not valid XML."""
    text = f"<root>{options.get('openXml') or ''}<rule/>{options.get('closeXml') or ''}</root>"
    try:
        # The namespace prefixes are not declared, so make them part of the name.
        # Inside <root>, a DOCTYPE and thus custom entities are syntax errors.
        root = ET.fromstring(re.sub(r"(</?[\w.-]+):", r"\1.", text))  # noqa: S314
    except ET.ParseError:
        return None

    def around(element):
        for child in element:
            if child.tag == "rule":
                return []
            inner = around(child)
            if inner is not None:
                attributes = {k.lower(): v.strip() for k, v in child.attrib.items()}
                return [(child.tag.lower().replace(".", ":", 1), attributes), *inner]
        return None

    return around(root)


def _advanced(options, trusted, lists):
    """(result, problem) of an advanced match. Its XML is hardly documented, so anything unfamiliar is a problem."""
    elements = _elements(options)
    if not elements:
        return UNKNOWN, "its XML has no match around the rule"
    results = []
    for tag, attributes in elements:
        tests, note, names, unknown = [], "", None, []
        expected = _BOOLEANS.get(attributes.pop("result", "true").lower())
        if not tag.startswith("match:"):
            return UNKNOWN, f"<{tag}> is not known"
        if expected is None:
            return UNKNOWN, f"the 'result' of <{tag}> is not known"
        for name, value in attributes.items():
            if name == "list-names":
                names = value
            elif name == "value" and tag == "match:request.type":
                tests.append(Known("CLIENT_REQ" in value.upper().split()))
            elif name == "check-ips" and re.fullmatch(r"connecting([-_ ]ip)?", value, re.IGNORECASE):
                pass  # Only the address of the connection counts, which cannot be forged.
            elif name == "check-ips" or re.search(r"header|forward|xff", name):
                note = f'The rule has the setting {name}="{value}"; check that visitors cannot forge their address'
            else:
                unknown.append(f'{name}="{value}"')
        if unknown:
            return UNKNOWN, f"<{tag}> has settings that are not known: {', '.join(unknown)}"
        if names is not None:
            if names not in lists:
                return UNKNOWN, f"network list '{names}' could not be used; see the warnings under Sources"
            tests.append(_membership(lists[names], trusted, note))
        if not tests:
            return UNKNOWN, f"<{tag}> has no condition that is known"
        result = _all(tests)
        results.append(result if expected or result.value is None else result._replace(value=not result.value))
    return _all(results), ""


def _match_variable(operator, options, values):
    known = values.get(_variable(options.get("variableName", "")), UNKNOWN)
    if known.value is None:
        return UNKNOWN
    if operator.endswith("EMPTY"):
        return known._replace(value=not known.value)
    texts = options.get("variableValues") or [] if operator.endswith("ONE_OF") else [options.get("variableExpression")]
    expected = [_fill(text or "", values) for text in texts]
    if any(e.value is None for e in expected):
        return UNKNOWN
    actual, wanted = known.value, [e.value for e in expected]
    if not options.get("matchCaseSensitive"):
        actual, wanted = actual.lower(), [w.lower() for w in wanted]
    matches = any(fnmatchcase(actual, w) for w in wanted) if options.get("matchWildcard") else actual in wanted
    return Known(matches, known.by_address or any(e.by_address for e in expected), known.note)
