"""DNS records from zone files in the standard (BIND) format, which most providers can export."""

from dataclasses import dataclass, field
from pathlib import Path

import dns.exception
import dns.rdatatype
import dns.zone

from ..models import DnsData, DnsRecord
from ..resolver import normalize


@dataclass
class ZoneFileOptions:
    files: dict = field(default_factory=dict, metadata={"path": True})  # {zone name: path}

    def validate(self):
        if not self.files:
            raise ValueError("'files' must map at least one zone name to a file")


def collect(options):
    data = DnsData()
    for name, path in options.files.items():
        zone_name = normalize(name)
        try:
            text = Path(path).read_text(encoding="utf-8")
            # Files may lack SOA and NS records, and $INCLUDE stays disabled.
            zone = dns.zone.from_text(text, origin=f"{zone_name}.", relativize=False, check_origin=False)
        except (OSError, ValueError, dns.exception.DNSException) as exc:
            data.failed = True
            data.warnings.append(f"Zone file for '{zone_name}' could not be read: {type(exc).__name__}: {exc}")
            continue
        data.zones.append({"zone": zone_name, "file": path})
        for owner, records in zone.iterate_rdatasets():
            data.records.append(
                DnsRecord(
                    zone=zone_name,
                    name=normalize(owner),
                    type=dns.rdatatype.to_text(records.rdtype),
                    values=[record.to_text() for record in records],
                    ttl=records.ttl,
                )
            )
    return data
