"""Follows a hostname through Edge DNS records and live DNS to its addresses."""

from dataclasses import dataclass, field

from .models import HOST_TYPES
from .netset import IPSet
from .resolver import LookupRecorder, normalize

# Names of the servers that deliver websites.
EDGE_SUFFIXES = (
    ".edgekey.net",
    ".edgesuite.net",
    ".akamaiedge.net",
    ".akamaized.net",
    ".akamai.net",
    ".akamaihd.net",
)
# Names of Global Traffic Management, which only answers DNS queries. They can lead to any server.
GTM_SUFFIX = ".akadns.net"


def is_edge(name):
    return name.endswith(EDGE_SUFFIXES)


def is_akamai_name(name):
    """True for names that Akamai assigns, as opposed to a website's own name."""
    return is_edge(name) or name.endswith(GTM_SUFFIX)


@dataclass
class HostView:
    name: str
    records: list = field(default_factory=list)
    addresses: list = field(default_factory=list)
    chain: list = field(default_factory=list)
    edge: bool = False
    problem: str = ""

    @property
    def address_set(self):
        return IPSet.parse(*self.addresses)


class DnsView:
    def __init__(self, records_by_name, resolver):
        self._records = records_by_name
        self._resolver = resolver
        self._cache = {}

    def records_for(self, name):
        """Host records for a name, falling back to the closest wildcard as a DNS server would."""
        if name in self._records:
            return [r for r in self._records[name] if r.type in HOST_TYPES]
        labels = name.split(".")
        for i in range(1, len(labels)):
            parent = ".".join(labels[i:])
            wildcard = f"*.{parent}"
            if wildcard in self._records:
                return [r for r in self._records[wildcard] if r.type in HOST_TYPES]
            if parent in self._records:
                break
        return []

    def prefetch(self, names):
        """Looks up in parallel what these names need from live DNS, and nothing else."""
        recorder = LookupRecorder()
        trial = DnsView(self._records, recorder)
        for name in names:
            trial.lookup(name)
        self._resolver.prefetch(recorder.names)

    def lookup(self, name):
        name = normalize(name)
        if name not in self._cache:
            self._cache[name] = self._follow(name)
        return self._cache[name]

    def _follow(self, name):
        view, current, seen = HostView(name), name, set()
        while True:
            if current in seen:
                view.problem = f"CNAME loop at '{current}'"
                return view
            seen.add(current)
            if is_edge(current):
                view.edge = True
                return view
            records = self.records_for(current)
            if not records:
                return self._live(view, current)
            view.records += records
            if any(r.type in ("AKAMAICDN", "AKAMAITLC") for r in records):
                view.edge = True
                view.chain += [v for r in records for v in r.values]
                return view
            alias = next((r for r in records if r.type == "CNAME" and r.values), None)
            if alias is None:
                # Several sources can hold the same zone, so drop repeated addresses.
                view.addresses = list(dict.fromkeys(v for r in records if r.type in ("A", "AAAA") for v in r.values))
                if not view.addresses:
                    view.problem = f"'{current}' has no addresses"
                return view
            current = normalize(alias.values[0])
            view.chain.append(current)

    def _live(self, view, name):
        if "*" in name:
            view.problem = f"'{name}' is a wildcard without address records"
            return view
        result = self._resolver.resolve(name)
        view.chain += result.cnames
        if any(is_edge(c) for c in result.cnames):
            view.edge = True
        elif result.status == "ok":
            view.addresses = list(result.addresses)
        elif result.status == "error":
            view.problem = f"'{name}' could not be resolved ({result.detail})"
        elif view.chain:
            view.problem = f"Dangling alias: '{name}' does not resolve (check for subdomain takeover)"
        else:
            view.problem = f"'{name}' does not resolve"
        return view
