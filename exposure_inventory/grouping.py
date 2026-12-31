"""Folds addresses and Akamai's own names into the hostnames that use them, so that a system is not listed twice."""

from .correlate import STATUS_PRIORITY
from .dnsview import is_akamai_name
from .netset import IntervalIndex, IPSet


def group(selected):
    """Takes and returns (asset, suppression labels, suppressed rules) tuples, plus {folded ID: host IDs}.

    An address keeps its own entry if some of it has no hostname, or if its hostnames look safer than
    it does. Suppressed and other assets are not mixed, so suppressing a hostname does not hide its address.
    """
    websites = _websites(selected)
    folded = {}
    for suppressed in (False, True):
        members = [asset for asset, labels, _ in selected if bool(labels) == suppressed]
        index = IntervalIndex([(a.addresses, a) for a in members if a.kind == "host"])
        for asset in members:
            if asset.kind != "address" or not asset.addresses:
                continue
            hosts = {h.id: h for h in index.overlapping(asset.addresses)}.values()
            named = IPSet([i for host in hosts for i in host.addresses.intervals])
            if asset.addresses.issubset(named) and _severity(asset) >= min(map(_severity, hosts)):
                folded[asset.id] = sorted(host.id for host in hosts)
                for host in hosts:
                    _merge(host, asset)
    for alias, users in websites:
        for website in users:
            _merge(website, alias)
            website.grouped += alias.grouped
        folded[alias.id] = sorted(website.id for website in users)
    for old, new in folded.items():
        folded[old] = sorted({i for asset_id in new for i in folded.get(asset_id, [asset_id])})
    kept = [item for item in selected if item[0].id not in folded]
    for asset, _, _ in kept:
        asset.related = {i for related in asset.related for i in folded.get(related, [related])} - {asset.id}
    return kept, folded


def _websites(selected):
    """Pairs each name such as x.akadns.net with the websites that use it as an alias or origin.

    Nothing is lost by folding it, because its addresses were already judged as part of each website.
    """
    hosts = {asset.name: (asset, bool(labels)) for asset, labels, _ in selected if asset.kind == "host"}
    users = {}
    for website, suppressed in hosts.values():
        if is_akamai_name(website.name):
            continue
        origins = {o["hostname"] for prop in website.properties.values() for o in prop.origins}
        for name in {*website.dns_chain, *origins}:
            if name in hosts and is_akamai_name(name):
                users.setdefault(name, []).append((website, suppressed))
    result = []
    for name, found in users.items():
        alias, alias_suppressed = hosts[name]
        same = [website for website, suppressed in found if suppressed == alias_suppressed]
        # If all websites are suppressed, so is their alias. A suppressed alias does not hide a website.
        if same or not alias_suppressed:
            result.append((alias, same or [website for website, _ in found]))
    return result


def _severity(asset):
    return STATUS_PRIORITY.index(asset.status)


def _merge(host, asset):
    """The host was judged by the same rules already, so only what is known from the address is added."""
    host.grouped.append(asset)
    host.sources |= asset.sources
    host.tags |= asset.tags
    if asset.addresses.issubset(host.addresses):
        host.related |= asset.related
        host.properties.update(asset.properties)
        host.protections.update(asset.protections)
