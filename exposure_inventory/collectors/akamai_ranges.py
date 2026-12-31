"""The addresses from which Akamai connects to origin servers."""

from ..netset import IPSet

# The same for all Akamai customers and published only as a document, last checked in December 2026:
# https://techdocs.akamai.com/origin-ip-acl/docs/update-your-origin-server
ORIGIN_IP_ACL = [
    "2.16.0.0/13",
    "23.0.0.0/12",
    "23.32.0.0/11",
    "23.192.0.0/11",
    "95.100.0.0/15",
    "184.24.0.0/13",
    "2a02:26f0::/32",
    "2405:9600::/32",
    "2600:1400::/24",
]

# Removed from that list on July 1, 2025 and given to other Akamai services, so they must not count.
FORMER_ORIGIN_IP_ACL = IPSet.parse(
    "23.64.0.0/14",
    "23.72.0.0/13",
    "69.192.0.0/16",
    "72.246.0.0/15",
    "88.221.0.0/16",
    "92.122.0.0/15",
    "96.6.0.0/15",
    "96.16.0.0/15",
    "104.64.0.0/10",
    "118.214.0.0/16",
    "172.224.0.0/12",
    "173.222.0.0/15",
    "184.50.0.0/15",
    "184.84.0.0/14",
)


def site_shield(client):
    """The ranges of the account's Site Shield maps, including proposed ones, which firewalls must admit in advance."""
    maps = client.get("/siteshield/v1/maps").get("siteShieldMaps") or []
    ranges = [cidr for item in maps for key in ("currentCidrs", "proposedCidrs") for cidr in item.get(key) or []]
    return IPSet.parse(*ranges).to_strings()
