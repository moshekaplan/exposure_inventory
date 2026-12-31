from pathlib import Path
from types import SimpleNamespace

import pytest

from exposure_inventory.collectors.akamai_client import AkamaiError
from exposure_inventory.config import load_config
from exposure_inventory.resolver import Resolver

DEMO = Path(__file__).parent.parent / "examples" / "demo"


class FakeClient:
    origin = "test"

    def __init__(self, data):
        self.data = data

    def get(self, path, **params):
        value = self.data.get(path)
        if value is None:
            raise AkamaiError(f"GET {path} returned HTTP 404", 404)
        if isinstance(value, Exception):
            raise value
        return value


def rule(
    name,
    source="any",
    destination="198.51.100.10",
    from_zone="External",
    to_zone="DMZ",
    action="allow",
    service="any",
    application="any",
    extra="",
):
    def block(tag, values):
        values = [values] if isinstance(values, str) else values
        return f"<{tag}>{''.join(f'<member>{v}</member>' for v in values)}</{tag}>"

    return (
        f'<entry name="{name}">{block("from", from_zone)}{block("to", to_zone)}{block("source", source)}'
        f"{block('destination', destination)}{block('application', application)}{block('service', service)}"
        f"<action>{action}</action>{extra}</entry>"
    )


def group_xml(name, pre="", post="", objects="", nat=""):
    return (
        f'<entry name="{name}">{objects}<pre-rulebase><security><rules>{pre}</rules></security>'
        f"<nat><rules>{nat}</rules></nat></pre-rulebase>"
        f"<post-rulebase><security><rules>{post}</rules></security></post-rulebase></entry>"
    )


def panorama(groups, shared="", hierarchy="", templates=""):
    readonly = (
        (
            f'<readonly><devices><entry name="localhost.localdomain"><device-group>{hierarchy}</device-group>'
            "</entry></devices></readonly>"
        )
        if hierarchy
        else ""
    )
    return (
        f'<config version="10.2.0"><shared>{shared}</shared>{readonly}<devices>'
        f'<entry name="localhost.localdomain"><device-group>{groups}</device-group>{templates}</entry>'
        "</devices></config>"
    )


@pytest.fixture
def env(tmp_path):
    """Builds a configuration around a Panorama XML string."""

    def build(xml, hosts=None, settings="", firewall="", akamai=False):
        (tmp_path / "pan.xml").write_text(xml)
        (tmp_path / "config.yaml").write_text(
            f"firewall:\n  xml_path: pan.xml\n{firewall}\n"
            f"akamai:\n  enabled: {str(akamai).lower()}\n  origin_access_ranges: [192.0.2.0/24]\n"
            "trusted_public_ranges: [203.0.113.0/24]\nowned_public_ranges: [198.51.100.0/24]\n" + settings
        )
        config = load_config(tmp_path / "config.yaml")
        return SimpleNamespace(config=config, path=tmp_path, resolver=OfflineResolver(hosts=hosts or {}))

    return build


class OfflineResolver(Resolver):
    """Never touches the network: names that are not listed do not exist."""

    def _lookup(self, name):
        self._hosts.setdefault(name, [])
        return super()._lookup(name)
