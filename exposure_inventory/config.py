"""Loading and validation of the YAML configuration file."""

from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

from .collectors import DNS_TYPES, FIREWALL_TYPES
from .collectors.base import path_option
from .netset import IPSet
from .suppress import ADDRESS, KINDS, RULE, Suppression


class ConfigError(Exception):
    pass


@dataclass
class FirewallSettings:
    """Settings that every firewall type has. Those of the specific type are in `options`."""

    type: str = "panorama"
    name: str = ""
    external_zones: list = field(default_factory=lambda: ["External"])
    partner_zones: list = field(default_factory=lambda: ["Partner"])
    exclude_private_partner_sources: bool = True
    exclude_private_external_destinations: bool = True
    options: Any = None
    # Not annotated, so that it is no setting of the file: only --no-verify-ssl can change it.
    verify_tls = True

    @property
    def key(self):
        """Identifies the source in reports and in the history, so it must not change between runs."""
        return f"firewall:{self.name}" if self.name else "firewall"

    @property
    def label(self):
        label = FIREWALL_TYPES[self.type].label
        return f"{label} ({self.name})" if self.name else label

    @property
    def zones(self):
        return self.external_zones + self.partner_zones

    def zone_roles(self, from_zones):
        """Which kinds of outside zone a rule with these source zones covers."""
        roles = (("external", self.external_zones), ("partner", self.partner_zones))
        return [role for role, zones in roles if zones and ("any" in from_zones or set(zones) & set(from_zones))]


@dataclass
class DnsSourceSettings:
    type: str = ""
    name: str = ""
    options: Any = None

    @property
    def key(self):
        return f"dns:{self.name or self.type}"

    @property
    def label(self):
        label = DNS_TYPES[self.type].label
        return f"{label} ({self.name})" if self.name else label


@dataclass
class AkamaiConfig:
    enabled: bool = True
    edge_dns: bool = True
    exclude_redirecting_sites: bool = True
    source: str = "api"
    data_path: str = path_option()
    edgerc_path: str = path_option("~/.edgerc")
    edgerc_section: str = "default"
    account_switch_key: str = ""
    zones: list = field(default_factory=list)
    origin_access_ranges: list = field(default_factory=list)
    # Not annotated, for the same reason as in FirewallSettings.
    verify_tls = True


@dataclass
class DnsConfig:
    resolvers: list = field(default_factory=list)
    timeout_seconds: float = 5.0
    hosts: dict = field(default_factory=dict)


@dataclass
class OutputConfig:
    directory: str = "./reports"
    formats: list = field(default_factory=lambda: ["json", "html"])


@dataclass
class Config:
    firewalls: list
    dns_sources: list
    akamai: AkamaiConfig
    dns: DnsConfig
    output: OutputConfig
    trusted_public_ranges: list
    owned_public_ranges: list
    overrides: list = field(default_factory=list)
    suppressions: list = field(default_factory=list)
    exclude_external_systems: bool = True

    def disable_tls_verification(self):
        for section in (self.akamai, *self.firewalls):
            section.verify_tls = False

    @property
    def trusted(self):
        """Public space that is not "outside": neither as the source of a rule, nor as the place of a system."""
        return IPSet.parse(*self.trusted_public_ranges, *self.owned_public_ranges)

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


def _resolve_paths(base, options):
    for option in fields(options):
        if option.metadata.get("path"):
            value = getattr(options, option.name)
            resolved = (
                {k: _relative_to(base, str(v)) for k, v in value.items()}
                if isinstance(value, dict)
                else _relative_to(base, value)
            )
            setattr(options, option.name, resolved)


def _typed_source(settings_class, types, where, raw, base):
    """Splits a section into the common settings and the options of the selected source type."""
    if not isinstance(raw, dict):
        raise ConfigError(f"'{where}' must be a mapping")
    common = {f.name for f in fields(settings_class)} - {"options"}
    settings = _section(settings_class, where, {k: v for k, v in raw.items() if k in common})
    if settings.type not in types:
        raise ConfigError(f"'{where}.type' must be one of: {', '.join(sorted(types))}")
    settings.options = _section(types[settings.type].options, where, {k: v for k, v in raw.items() if k not in common})
    _resolve_paths(base, settings.options)
    if hasattr(settings.options, "validate"):
        try:
            settings.options.validate()
        except ValueError as exc:
            raise ConfigError(f"'{where}': {exc}") from exc
    return settings


def _firewall(where, raw, base):
    if not isinstance(raw, dict):
        raise ConfigError(f"'{where}' must be a mapping")
    raw = dict(raw)
    zones = raw.pop("zones", None) or {}
    if not isinstance(zones, dict) or set(zones) - {"external", "partner"}:
        raise ConfigError(f"'{where}.zones' supports only 'external' and 'partner'")
    for role in ("external", "partner"):
        if role in zones:
            raw[f"{role}_zones"] = zones[role] or []
    settings = _typed_source(FirewallSettings, FIREWALL_TYPES, where, raw, base)
    if not settings.zones:
        raise ConfigError(f"Configure at least one zone under '{where}.zones'")
    return settings


def _require_unique(where, sources):
    keys = [s.key for s in sources]
    duplicates = sorted({k for k in keys if keys.count(k) > 1})
    if duplicates:
        raise ConfigError(f"Each entry in '{where}' needs its own 'name'")


OVERRIDE_KEYS = {"match", "owner", "notes"}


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
    return entries


def _suppressions(raw, firewalls):
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ConfigError("'suppress' must be a list")
    result = []
    for number, entry in enumerate(raw):
        where = f"suppress[{number}]"
        if not isinstance(entry, dict) or len(set(entry) & set(KINDS)) != 1:
            raise ConfigError(f"'{where}' needs exactly one of: {', '.join(KINDS)}")
        kind = next(k for k in KINDS if k in entry)
        allowed = {kind, "reason"} | ({"firewall", "device_group"} if kind == RULE else set())
        unknown = sorted(map(str, set(entry) - allowed))
        if unknown:
            raise ConfigError(f"Unknown setting(s) in '{where}': {', '.join(unknown)}")
        for key, value in entry.items():
            if not isinstance(value, str) or not value.strip():
                raise ConfigError(f"'{where}.{key}' must be text; put numbers in quotes")
        if kind == ADDRESS:
            _ranges(f"{where}.{kind}", [entry[kind]])
        elif not entry[kind].strip("*?. "):
            raise ConfigError(f"'{where}.{kind}' would match everything")
        if "firewall" in entry and entry["firewall"] not in [f.name for f in firewalls]:
            raise ConfigError(f"'{where}.firewall' is not the 'name' of a configured firewall")
        options = {k: v for k, v in entry.items() if k != kind}
        suppression = Suppression(kind, entry[kind].strip(), **options)
        if suppression not in result:
            result.append(suppression)
    return result


def load_config(path):
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"Cannot read config file: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("The config file must contain a mapping")

    allowed = {
        "firewall",
        "akamai",
        "dns",
        "dns_sources",
        "output",
        "overrides_path",
        "suppress",
        "trusted_public_ranges",
        "owned_public_ranges",
        "exclude_external_systems",
    }
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ConfigError(f"Unknown top-level setting(s): {', '.join(map(str, unknown))}")

    base = path.resolve().parent
    # One firewall can be given directly; several are given as a list.
    firewall_raw = raw.get("firewall") or {}
    if isinstance(firewall_raw, list):
        firewalls = [_firewall(f"firewall[{n}]", item, base) for n, item in enumerate(firewall_raw)]
    else:
        firewalls = [_firewall("firewall", firewall_raw, base)]
    _require_unique("firewall", firewalls)
    dns_raw = raw.get("dns_sources") or []
    if not isinstance(dns_raw, list):
        raise ConfigError("'dns_sources' must be a list")
    dns_sources = [
        _typed_source(DnsSourceSettings, DNS_TYPES, f"dns_sources[{n}]", item, base) for n, item in enumerate(dns_raw)
    ]
    _require_unique("dns_sources", dns_sources)

    exclude_external = raw.get("exclude_external_systems", True)
    if not isinstance(exclude_external, bool):
        raise ConfigError("'exclude_external_systems' must be true or false")
    config = Config(
        exclude_external_systems=exclude_external,
        firewalls=firewalls,
        dns_sources=dns_sources,
        akamai=_section(AkamaiConfig, "akamai", raw.get("akamai")),
        dns=_section(DnsConfig, "dns", raw.get("dns")),
        output=_section(OutputConfig, "output", raw.get("output")),
        trusted_public_ranges=_ranges("trusted_public_ranges", raw.get("trusted_public_ranges")),
        owned_public_ranges=_ranges("owned_public_ranges", raw.get("owned_public_ranges")),
        suppressions=_suppressions(raw.get("suppress"), firewalls),
    )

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

    _resolve_paths(base, config.akamai)
    config.output.directory = _relative_to(base, config.output.directory)
    overrides_path = raw.get("overrides_path") or ""
    if not isinstance(overrides_path, str):
        raise ConfigError("'overrides_path' must be a str")
    if overrides_path:
        config.overrides = load_overrides(_relative_to(base, overrides_path))
    return config
