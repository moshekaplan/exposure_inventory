"""Loading and validation of the YAML configuration file."""

from dataclasses import dataclass, field, fields
from pathlib import Path

import yaml

from .netset import IPSet


class ConfigError(Exception):
    pass


@dataclass
class FirewallConfig:
    source: str = "file"
    xml_path: str = ""
    api_host: str = ""
    api_key_env: str = "PANORAMA_API_KEY"
    api_ca_bundle: str = ""
    device_groups: list = field(default_factory=list)
    external_zones: list = field(default_factory=lambda: ["External"])
    partner_zones: list = field(default_factory=lambda: ["Partner"])
    exclude_private_partner_sources: bool = True
    ancestor_objects_take_precedence: bool = False


@dataclass
class AkamaiConfig:
    enabled: bool = True
    source: str = "api"
    data_path: str = ""
    edgerc_path: str = "~/.edgerc"
    edgerc_section: str = "default"
    account_switch_key: str = ""
    zones: list = field(default_factory=list)
    origin_access_ranges: list = field(default_factory=list)


@dataclass
class DnsConfig:
    resolvers: list = field(default_factory=list)
    timeout_seconds: float = 5.0
    hosts: dict = field(default_factory=dict)


@dataclass
class ClassificationConfig:
    overrides_path: str = ""
    ot_zones: list = field(default_factory=list)
    ot_tags: list = field(default_factory=list)


@dataclass
class OutputConfig:
    directory: str = "./reports"
    formats: list = field(default_factory=lambda: ["json", "html"])


@dataclass
class Config:
    firewall: FirewallConfig
    akamai: AkamaiConfig
    dns: DnsConfig
    classification: ClassificationConfig
    output: OutputConfig
    trusted_public_ranges: list
    owned_public_ranges: list
    overrides: list = field(default_factory=list)

    @property
    def trusted(self):
        return IPSet.parse(*self.trusted_public_ranges)

    @property
    def owned(self):
        return IPSet.parse(*self.owned_public_ranges) | self.trusted

    @property
    def akamai_ranges(self):
        return IPSet.parse(*self.akamai.origin_access_ranges)


def _section(cls, name, raw):
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(f"'{name}' must be a mapping")
    known = {f.name: f for f in fields(cls)}
    unknown = sorted(set(raw) - set(known))
    if unknown:
        raise ConfigError(f"Unknown setting(s) in '{name}': {', '.join(map(str, unknown))}")
    section = cls()
    for key, value in raw.items():
        default = getattr(section, key)
        if value is None:
            continue
        expected = (int, float) if isinstance(default, float) else type(default)
        if not isinstance(value, expected) or (isinstance(value, bool) and not isinstance(default, bool)):
            raise ConfigError(f"'{name}.{key}' must be a {type(default).__name__}")
        setattr(section, key, value)
    return section


def _ranges(name, values):
    if values is None:
        return []
    if not isinstance(values, list):
        raise ConfigError(f"'{name}' must be a list")
    for value in values:
        try:
            parsed = IPSet.parse(value)
        except ValueError as exc:
            raise ConfigError(f"'{name}' contains an invalid range: {exc}") from exc
        if any(start == 0 and end in (2**32 - 1, 2**128 - 1) for _, start, end in parsed.intervals):
            raise ConfigError(f"'{name}' must not contain the whole internet ({value})")
    return [str(v) for v in values]


def _relative_to(base, value):
    if not value:
        return ""
    path = Path(value).expanduser()
    return str(path if path.is_absolute() else base / path)


OVERRIDE_KEYS = {"match", "technology", "owner", "notes"}


def load_overrides(path):
    try:
        entries = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"Cannot read overrides file: {exc}") from exc
    if not isinstance(entries, list):
        raise ConfigError("The overrides file must contain a list")
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("match"), str):
            raise ConfigError("Each override needs a 'match' (hostname pattern, address or range)")
        unknown = set(entry) - OVERRIDE_KEYS
        if unknown:
            raise ConfigError(f"Unknown override setting(s): {', '.join(sorted(map(str, unknown)))}")
        if entry.get("technology") not in (None, "IT", "OT"):
            raise ConfigError(f"Override '{entry['match']}': technology must be IT or OT")
    return entries


def load_config(path):
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"Cannot read config file: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("The config file must contain a mapping")

    allowed = {"firewall", "akamai", "dns", "classification", "output",
               "trusted_public_ranges", "owned_public_ranges"}
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ConfigError(f"Unknown top-level setting(s): {', '.join(map(str, unknown))}")

    firewall_raw = raw.get("firewall") or {}
    if not isinstance(firewall_raw, dict):
        raise ConfigError("'firewall' must be a mapping")
    firewall_raw = dict(firewall_raw)
    zones = firewall_raw.pop("zones", None) or {}
    if not isinstance(zones, dict) or set(zones) - {"external", "partner"}:
        raise ConfigError("'firewall.zones' supports only 'external' and 'partner'")
    for role in ("external", "partner"):
        if role in zones:
            firewall_raw[f"{role}_zones"] = zones[role] or []

    base = path.resolve().parent
    config = Config(
        firewall=_section(FirewallConfig, "firewall", firewall_raw),
        akamai=_section(AkamaiConfig, "akamai", raw.get("akamai")),
        dns=_section(DnsConfig, "dns", raw.get("dns")),
        classification=_section(ClassificationConfig, "classification", raw.get("classification")),
        output=_section(OutputConfig, "output", raw.get("output")),
        trusted_public_ranges=_ranges("trusted_public_ranges", raw.get("trusted_public_ranges")),
        owned_public_ranges=_ranges("owned_public_ranges", raw.get("owned_public_ranges")),
    )

    fw = config.firewall
    if fw.source not in ("file", "api"):
        raise ConfigError("'firewall.source' must be 'file' or 'api'")
    if fw.source == "file" and not fw.xml_path:
        raise ConfigError("'firewall.xml_path' is required when firewall.source is 'file'")
    if fw.source == "api" and not fw.api_host:
        raise ConfigError("'firewall.api_host' is required when firewall.source is 'api'")
    if not fw.external_zones and not fw.partner_zones:
        raise ConfigError("Configure at least one zone under 'firewall.zones'")
    if config.akamai.source not in ("api", "file"):
        raise ConfigError("'akamai.source' must be 'api' or 'file'")
    if config.akamai.enabled and config.akamai.source == "file" and not config.akamai.data_path:
        raise ConfigError("'akamai.data_path' is required when akamai.source is 'file'")
    bad_formats = set(config.output.formats) - {"json", "html"}
    if bad_formats or not config.output.formats:
        raise ConfigError("'output.formats' must contain json and/or html")
    _ranges("akamai.origin_access_ranges", config.akamai.origin_access_ranges)
    for name, addresses in config.dns.hosts.items():
        _ranges(f"dns.hosts.{name}", addresses)

    fw.xml_path = _relative_to(base, fw.xml_path)
    fw.api_ca_bundle = _relative_to(base, fw.api_ca_bundle)
    config.akamai.data_path = _relative_to(base, config.akamai.data_path)
    config.akamai.edgerc_path = _relative_to(base, config.akamai.edgerc_path)
    config.classification.overrides_path = _relative_to(base, config.classification.overrides_path)
    config.output.directory = _relative_to(base, config.output.directory)
    if config.classification.overrides_path:
        config.overrides = load_overrides(config.classification.overrides_path)
    return config
