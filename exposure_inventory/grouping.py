"""Folds addresses into the hostnames that point to them, so that a system is not listed twice."""

from .correlate import STATUS_PRIORITY
from .netset import IntervalIndex, IPSet


def group(selected):
    """Takes and returns (asset, suppression labels, suppressed rules) tuples, plus {folded ID: host IDs}.

    An address keeps its own entry if some of it has no hostname, or if its hostnames look safer than
    it does. Suppressed and other assets are not mixed, so suppressing a hostname does not hide its address.
    """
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
    kept = [item for item in selected if item[0].id not in folded]
    for asset, _, _ in kept:
        asset.related = {i for related in asset.related for i in folded.get(related, [related])} - {asset.id}
    return kept, folded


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
