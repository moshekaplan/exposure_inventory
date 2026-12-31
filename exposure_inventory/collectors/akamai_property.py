"""Hostnames and origins from active Akamai Property Manager configurations."""

import re
from dataclasses import dataclass, field

from ..models import evidence_id
from ..resolver import normalize
from . import akamai_redirect
from .akamai_client import AkamaiError

_VARIABLE = re.compile(r"\{\{\s*(?:user\.)?([\w.]+)\s*\}\}")


@dataclass
class Property:
    id: str
    property_id: str
    name: str
    version: int
    contract: str
    group: str
    hostnames: dict = field(default_factory=dict)
    origins: list = field(default_factory=list)
    ip_conditions: list = field(default_factory=list)
    # The rules that decide about redirects, and the initial values of variables in them.
    redirect_steps: list = field(default_factory=list)
    variables: dict = field(default_factory=dict)
    # Network lists named in advanced matches: their evidence IDs, and the addresses for each 'list-names'.
    network_lists: list = field(default_factory=list)
    list_addresses: dict = field(default_factory=dict)
    problems: list = field(default_factory=list)

    def to_evidence(self):
        evidence = dict(vars(self))
        # Variables can hold secrets.
        del evidence["variables"], evidence["list_addresses"]
        evidence["redirects"] = [s for s in evidence.pop("redirect_steps") if s["behavior"] != "setVariable"]
        return evidence


@dataclass
class PropertyData:
    properties: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    failed: bool = False


def collect(client):
    data = PropertyData()
    listed = {}
    for group in client.get("/papi/v1/groups").get("groups", {}).get("items", []):
        for contract in group.get("contractIds", []):
            try:
                response = client.get("/papi/v1/properties", contractId=contract, groupId=group["groupId"])
            except AkamaiError as exc:
                data.failed = True
                data.warnings.append(f"Properties in group '{group.get('groupName')}' could not be listed: {exc}")
                continue
            for item in response.get("properties", {}).get("items", []):
                listed[item["propertyId"]] = item

    includes = {}
    for item in listed.values():
        version = item.get("productionVersion")
        if not version:
            continue
        prop = Property(
            evidence_id("property", item["propertyId"], version),
            item["propertyId"],
            item.get("propertyName", ""),
            version,
            item.get("contractId", ""),
            item.get("groupId", ""),
        )
        try:
            _load(client, item, prop, includes)
        except AkamaiError as exc:
            data.failed = True
            prop.problems.append(str(exc))
            data.warnings.append(f"Property '{prop.name}' could not be read completely: {exc}")
        data.properties.append(prop)
    return data


def _load(client, item, prop, includes):
    scope = {"contractId": prop.contract, "groupId": prop.group}
    base = f"/papi/v1/properties/{prop.property_id}"
    if item.get("propertyType") == "HOSTNAME_BUCKET":
        offset, size = 0, 500
        while True:
            page = client.get(f"{base}/hostnames", network="PRODUCTION", offset=offset, limit=size, **scope).get(
                "hostnames", {}
            )
            entries = page.get("items", [])
            for host in entries:
                if host.get("productionCnameTo"):
                    prop.hostnames[normalize(host["cnameFrom"])] = normalize(host["productionCnameTo"])
            offset += len(entries)
            if not entries or offset >= page.get("totalItems", 0):
                break
    else:
        response = client.get(f"{base}/versions/{prop.version}/hostnames", **scope)
        for host in response.get("hostnames", {}).get("items", []):
            if host.get("cnameFrom"):
                prop.hostnames[normalize(host["cnameFrom"])] = normalize(host.get("cnameTo") or "")

    rules = client.get(f"{base}/versions/{prop.version}/rules", **scope).get("rules", {})
    variables = _variables(rules)
    _walk(rules, [], prop, variables, "")
    for include_id in _include_ids(rules):
        if include_id not in includes:
            includes[include_id] = _fetch_include(client, include_id, scope)
        name, tree, problem = includes[include_id]
        if problem:
            prop.problems.append(problem)
        else:
            prop.variables.update(_variables(tree))
            _walk(tree, [], prop, {**variables, **_variables(tree)}, f"include {name}: ")
    prop.variables.update(variables)
    prop.redirect_steps = list(akamai_redirect.steps(rules, lambda i: includes.get(i, ("", {}))[:2]))


def _fetch_include(client, include_id, scope):
    """Origins can be defined in includes. A failure is reported on the property, not raised."""
    path = f"/papi/v1/includes/inc_{include_id}"
    try:
        items = client.get(path, **scope).get("includes", {}).get("items", [])
        version = items[0].get("productionVersion") if items else None
        if not version:
            return "", {}, f"Include {include_id} has no active production version"
        tree = client.get(f"{path}/versions/{version}/rules", **scope).get("rules", {})
        return items[0].get("includeName", include_id), tree, ""
    except AkamaiError as exc:
        return "", {}, f"Include {include_id} could not be read: {exc}"


def _variables(rules):
    return {v.get("name", "").upper(): v.get("value") or "" for v in rules.get("variables", [])}


def _substitute(text, variables):
    return _VARIABLE.sub(lambda m: variables.get(m.group(1).upper(), m.group(0)), text)


def _include_ids(rule):
    ids = [
        str(b.get("options", {}).get("id", "")).removeprefix("inc_")
        for b in rule.get("behaviors", [])
        if b.get("name") == "include"
    ]
    for child in rule.get("children", []):
        ids += _include_ids(child)
    return list(dict.fromkeys(i for i in ids if i))


def _walk(rule, path, prop, variables, prefix):
    path = path + [rule.get("name", "")]
    location = prefix + " > ".join(path)
    behaviors = {b.get("name"): b.get("options", {}) for b in rule.get("behaviors", [])}
    for behavior in rule.get("behaviors", []):
        if behavior.get("name") != "origin":
            continue
        options = behavior.get("options", {})
        kind = options.get("originType", "CUSTOMER")
        if kind != "CUSTOMER":
            prop.origins.append({"rule": location, "type": kind, "hostname": "", "unresolved": ""})
            continue
        configured = options.get("hostname") or ""
        hostname = _substitute(configured, variables)
        origin = {"rule": location, "type": kind, "hostname": normalize(hostname), "unresolved": ""}
        if hostname != configured:
            origin["configured_as"] = configured
        if not hostname or "{{" in hostname:
            origin["hostname"] = ""
            origin["unresolved"] = configured or "empty"
        prop.origins.append(origin)
    criteria = rule.get("criteria", [])
    addresses = [c for c in criteria if c.get("name") == "clientIp"]
    if addresses and ("denyAccess" in behaviors or _denies(rule)):
        prop.ip_conditions.append(
            {
                "rule": location,
                "conditions": [
                    {
                        "operator": c.get("options", {}).get("matchOperator", ""),
                        "values": c.get("options", {}).get("values", []),
                    }
                    for c in addresses
                ],
            }
        )
    for child in rule.get("children", []):
        _walk(child, path, prop, variables, prefix)


def _denies(rule):
    return any(
        any(b.get("name") == "denyAccess" for b in child.get("behaviors", [])) or _denies(child)
        for child in rule.get("children", [])
    )
