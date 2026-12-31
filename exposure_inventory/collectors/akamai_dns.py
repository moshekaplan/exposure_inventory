"""Zones and records from Akamai Edge DNS."""

from urllib.parse import quote

from ..models import DnsData, DnsRecord
from ..resolver import normalize
from .akamai_client import AkamaiError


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
            data.records.append(DnsRecord(zone, name, record_type, values, item.get("ttl")))
    return data
