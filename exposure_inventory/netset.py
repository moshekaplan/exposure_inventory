"""Immutable sets of IP addresses, stored as merged integer intervals."""

import ipaddress
from bisect import bisect_right

_MAX = {4: 2**32 - 1, 6: 2**128 - 1}
_ADDRESS = {4: ipaddress.IPv4Address, 6: ipaddress.IPv6Address}


def _merge(intervals):
    merged = []
    for version, start, end in sorted(intervals):
        if merged and merged[-1][0] == version and start <= merged[-1][2] + 1:
            merged[-1][2] = max(merged[-1][2], end)
        else:
            merged.append([version, start, end])
    return tuple(tuple(item) for item in merged)


class IPSet:
    __slots__ = ("intervals",)

    def __init__(self, intervals=()):
        self.intervals = _merge(intervals)

    @classmethod
    def parse(cls, *values):
        """Accepts addresses, CIDRs and 'start-end' ranges. Raises ValueError."""
        intervals = []
        for value in values:
            value = str(value).strip()
            if "-" in value:
                start, end = (ipaddress.ip_address(part.strip()) for part in value.split("-", 1))
                if start.version != end.version or int(start) > int(end):
                    raise ValueError(f"Invalid address range: {value}")
                intervals.append((start.version, int(start), int(end)))
            else:
                net = ipaddress.ip_network(value, strict=False)
                intervals.append((net.version, int(net.network_address), int(net.broadcast_address)))
        return cls(intervals)

    @classmethod
    def everything(cls):
        return cls((version, 0, top) for version, top in _MAX.items())

    def __bool__(self):
        return bool(self.intervals)

    def __eq__(self, other):
        return isinstance(other, IPSet) and self.intervals == other.intervals

    def __hash__(self):
        return hash(self.intervals)

    def __repr__(self):
        return f"IPSet({', '.join(self.to_strings())})"

    def __or__(self, other):
        return IPSet(self.intervals + other.intervals)

    def __sub__(self, other):
        result = []
        for version, start, end in self.intervals:
            cursor = start
            for o_version, o_start, o_end in other.intervals:
                if o_version != version or o_end < cursor or o_start > end:
                    continue
                if o_start > cursor:
                    result.append((version, cursor, o_start - 1))
                cursor = o_end + 1
                if cursor > end:
                    break
            if cursor <= end:
                result.append((version, cursor, end))
        return IPSet(result)

    def __and__(self, other):
        return self - (self - other)

    def overlaps(self, other):
        return any(
            v1 == v2 and s1 <= e2 and s2 <= e1 for v1, s1, e1 in self.intervals for v2, s2, e2 in other.intervals
        )

    def issubset(self, other):
        return not self - other

    def complement(self):
        return IPSet.everything() - self

    def covers_a_whole_family(self):
        """True if the set contains every IPv4 or every IPv6 address."""
        return any(start == 0 and end == _MAX[version] for version, start, end in self.intervals)

    def size(self):
        return sum(end - start + 1 for _, start, end in self.intervals)

    def single(self):
        """The only address in this set, or None."""
        if len(self.intervals) == 1 and self.intervals[0][1] == self.intervals[0][2]:
            version, start, _ = self.intervals[0]
            return str(_ADDRESS[version](start))
        return None

    def offset_of(self, address):
        """Position of an address within a single-interval set, or None."""
        ip = ipaddress.ip_address(address)
        if len(self.intervals) != 1:
            return None
        version, start, end = self.intervals[0]
        return int(ip) - start if ip.version == version and start <= int(ip) <= end else None

    def at(self, offset):
        version, start, _ = self.intervals[0]
        return str(_ADDRESS[version](start + offset))

    def to_strings(self):
        output = []
        for version, start, end in self.intervals:
            first, last = _ADDRESS[version](start), _ADDRESS[version](end)
            if start == end:
                output.append(str(first))
                continue
            networks = list(ipaddress.summarize_address_range(first, last))
            output.append(str(networks[0]) if len(networks) == 1 else f"{first}-{last}")
        return output


class IntervalIndex:
    """Finds the items whose addresses overlap a query without scanning all of them."""

    def __init__(self, pairs):
        """`pairs` holds (IPSet, item) tuples."""
        self._by_version = {}
        rows = [(v, start, end, n) for n, (addresses, _) in enumerate(pairs) for v, start, end in addresses.intervals]
        self._items = [item for _, item in pairs]
        for version in _MAX:
            selected = sorted(row[1:] for row in rows if row[0] == version)
            highest, reach = -1, []
            for _, end, _ in selected:
                highest = max(highest, end)
                reach.append(highest)
            self._by_version[version] = ([row[0] for row in selected], reach, selected)

    def overlapping(self, addresses):
        hits = set()
        for version, start, end in addresses.intervals:
            starts, reach, rows = self._by_version[version]
            position = bisect_right(starts, end) - 1
            while position >= 0 and reach[position] >= start:
                if rows[position][1] >= start:
                    hits.add(rows[position][2])
                position -= 1
        return [self._items[n] for n in sorted(hits)]


RFC1918 = IPSet.parse("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")

# Space that cannot be reached from the internet, whatever a rule or DNS record says.
NOT_INTERNET_ROUTABLE = RFC1918 | IPSet.parse(
    "0.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/3",
    "::/127",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)
