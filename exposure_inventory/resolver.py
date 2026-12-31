"""DNS resolution that keeps enough detail to serve as evidence."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

import dns.exception
import dns.resolver


def normalize(name):
    return str(name).strip().rstrip(".").lower()


@dataclass
class Resolution:
    name: str
    status: str  # ok | not_found | error
    addresses: list = field(default_factory=list)
    cnames: list = field(default_factory=list)
    resolver: str = ""
    resolved_at: str = ""
    detail: str = ""


class LookupRecorder:
    """Stands in for a resolver to find out which names are needed, so they can be looked up in parallel."""

    def __init__(self):
        self.names = set()

    def resolve(self, name):
        name = normalize(name)
        self.names.add(name)
        return Resolution(name, "not_found")


class Resolver:
    """Looks up A and AAAA records. `hosts` entries take the place of live DNS."""

    def __init__(self, nameservers=(), timeout=5.0, hosts=None):
        self._nameservers = list(nameservers)
        self._timeout = timeout
        self._hosts = {normalize(k): [str(a) for a in v] for k, v in (hosts or {}).items()}
        self._cache = {}
        self._dns = None

    def _backend(self):
        if self._dns is None:
            self._dns = dns.resolver.Resolver(configure=not self._nameservers)
            if self._nameservers:
                self._dns.nameservers = self._nameservers
            self._dns.lifetime = self._timeout
        return self._dns

    def resolve(self, name):
        name = normalize(name)
        if name not in self._cache:
            self._cache[name] = self._lookup(name)
        return self._cache[name]

    def prefetch(self, names):
        pending = sorted({normalize(n) for n in names} - set(self._cache))
        if pending:
            with ThreadPoolExecutor(max_workers=16) as pool:
                self._cache.update(zip(pending, pool.map(self._lookup, pending), strict=True))

    def results(self):
        return dict(self._cache)

    def _lookup(self, name):
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if name in self._hosts:
            found = self._hosts[name]
            return Resolution(name, "ok" if found else "not_found", found, resolver="config dns.hosts", resolved_at=now)
        try:
            backend = self._backend()
        except dns.exception.DNSException as exc:
            return Resolution(name, "error", resolved_at=now, detail=str(exc))

        result = Resolution(name, "not_found", resolved_at=now, resolver=", ".join(str(n) for n in backend.nameservers))
        errors = []
        for record_type in ("A", "AAAA"):
            try:
                answer = backend.resolve(name, record_type, search=False, raise_on_no_answer=False)
            except dns.resolver.NXDOMAIN:
                result.detail = "NXDOMAIN"
                break
            except (dns.exception.DNSException, OSError, ValueError) as exc:
                errors.append(f"{record_type}: {type(exc).__name__}")
                if isinstance(exc, dns.exception.Timeout):
                    break  # The other type would most likely time out too.
                continue
            for rrset in answer.response.answer:
                for record in rrset:
                    if record.rdtype == dns.rdatatype.CNAME:
                        target = normalize(record.target)
                        if target not in result.cnames:
                            result.cnames.append(target)
            if answer.rrset is not None:
                result.addresses += [record.address for record in answer.rrset]
        if errors:
            result.detail = "; ".join(errors)
        if result.addresses:
            result.status = "ok"
        elif errors:
            result.status = "error"
        return result
