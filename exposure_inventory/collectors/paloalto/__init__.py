"""Reads a Panorama configuration."""

from dataclasses import dataclass, field

from ...models import FirewallData
from ...resolver import LookupRecorder
from ..base import path_option
from . import device_services, loader
from .loader import FirewallConfigError
from .objects import AddressExpander, ServiceExpander
from .rules import RuleReader
from .scopes import Scopes

__all__ = ["FirewallConfigError", "PanoramaOptions", "collect"]


@dataclass
class PanoramaOptions:
    source: str = "file"
    xml_path: str = path_option()
    api_host: str = ""
    api_key_env: str = "PANORAMA_API_KEY"
    api_ca_bundle: str = path_option()
    device_groups: list = field(default_factory=list)
    ancestor_objects_take_precedence: bool = False

    def validate(self):
        if self.source not in ("file", "api"):
            raise ValueError("'source' must be 'file' or 'api'")
        if self.source == "file" and not self.xml_path:
            raise ValueError("'xml_path' is required when source is 'file'")
        if self.source == "api" and not self.api_host:
            raise ValueError("'api_host' is required when source is 'api'")


def collect(options, settings, resolver):
    root, details = loader.load(options, settings.verify_tls)
    scopes = Scopes(root, options.device_groups, options.ancestor_objects_take_precedence)

    def read_rules(resolver):
        addresses = AddressExpander(scopes, resolver)
        reader = RuleReader(scopes, addresses, ServiceExpander(scopes), settings)
        return reader.policies(), reader.nat_rules(), list(addresses.warnings.values())

    # A trial run finds the hostnames that matter, so that only those are looked up, in parallel.
    recorder = LookupRecorder()
    policies, nat_rules, notes = read_rules(recorder)
    if recorder.names:
        resolver.prefetch(recorder.names)
        policies, nat_rules, notes = read_rules(resolver)
    warnings = scopes.warnings + notes
    private_paths, unchecked = device_services.private_paths(root, set(settings.external_zones))
    return FirewallData(
        policies=policies,
        nat_rules=nat_rules,
        device_services=device_services.collect(root, set(settings.zones), warnings),
        private_paths=private_paths,
        unchecked_zones=unchecked,
        details={
            **details,
            "device_groups": scopes.selected,
            "ancestor_objects_take_precedence": options.ancestor_objects_take_precedence,
        },
        warnings=warnings,
    )
