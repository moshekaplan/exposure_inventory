"""The available source types. Register new ones here; see docs/ADDING_SOURCES.md."""

from . import paloalto, zone_file
from .base import SourceType

FIREWALL_TYPES = {
    "panorama": SourceType("Panorama configuration", paloalto.PanoramaOptions, paloalto.collect),
}

# Akamai Edge DNS is not listed because it shares its connection with the other Akamai services
# and is configured in the 'akamai' section.
DNS_TYPES = {
    "zone_file": SourceType("DNS zone files", zone_file.ZoneFileOptions, zone_file.collect),
}
