"""Zones and records from Akamai Edge DNS."""

from dataclasses import dataclass, field
from urllib.parse import quote

from ..resolver import normalize
from .akamai_client import AkamaiError
from .paloalto.rules import evidence_id

HOST_TYPES = ("A", "AAAA", "CNAME", "AKAMAICDN", "AKAMAITLC")


@dataclass
class DnsRecord:
    id: str
    zone: str
    name: str
    type: str
    values: list
    ttl: int | None = None

    def to_evidence(self):
        return dict(vars(self))


@dataclass
class DnsData:
    zones: list = field(default_factory=list)
    records: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    failed: bool = False

    def by_name(self):
        index = {}
        for record in self.records:
            index.setdefault(record.name, []).append(record)
        return index


def collect(client, only_zones=()):
    data = DnsData()
    wanted = {normalize(z) for z in only_zones}
    listed = client.get("/config-dns/v2/zones", showAll="true").get("zones", [])
    zones = {normalize(z["zone"]): z for z in listed}
    for missing in sorted(wanted - set(zones)):
        data.failed = True
        data.warnings.append(f"Zone '{missing}' is not available to this Akamai API client.")

    record_sets = {}

    def fetch(zone):
        if zone not in record_sets:
            response = client.get(f"/config-dns/v2/zones/{quote(zone)}/recordsets", showAll="true")
            record_sets[zone] = response.get("recordsets", [])
        return record_sets[zone]

    for zone, details in sorted(zones.items()):
        if wanted and zone not in wanted:
            continue
        kind, target = details.get("type", ""), normalize(details.get("target") or "")
        data.zones.append(
            {
                "zone": zone,
                "type": kind,
                "state": details.get("activationState", ""),
                "contract": details.get("contractId", ""),
                **({"alias_of": target} if target else {}),
            }
        )
        try:
            # Alias zones have no records of their own; they answer with the target zone's records.
            records = fetch(target if kind.upper() == "ALIAS" and target else zone)
        except AkamaiError as exc:
            data.failed = True
            data.warnings.append(f"Records of zone '{zone}' could not be read: {exc}")
            continue
        for item in records:
            name = normalize(item["name"])
            if kind.upper() == "ALIAS" and target and (name == target or name.endswith("." + target)):
                name = name[: -len(target)] + zone
            record_type = item["type"].upper()
            values = [str(v) for v in item.get("rdata", [])]
            data.records.append(
                DnsRecord(evidence_id("dns", zone, name, record_type), zone, name, record_type, values, item.get("ttl"))
            )
            if record_type == "NS" and name != zone:
                data.warnings.append(
                    f"Subdomain '{name}' is delegated to {', '.join(values)}; its records are not in zone '{zone}'."
                )
    return data
