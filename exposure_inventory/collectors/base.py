"""What a source type consists of. See docs/ADDING_SOURCES.md."""

from collections.abc import Callable
from dataclasses import dataclass, field


class SourceError(Exception):
    """A source cannot be read. The message is shown in the report; other sources are still used."""


@dataclass(frozen=True)
class SourceType:
    label: str
    # A dataclass whose fields are the settings of this source type. All fields need defaults.
    # An optional validate() method raises ValueError if the settings do not make sense.
    options: type
    # Firewalls: collect(options, settings, resolver) -> FirewallData. DNS: collect(options) -> DnsData.
    collect: Callable


def path_option(default=""):
    """An option holding a file path, which is resolved relative to the configuration file.

    For a mapping with paths as values, use field(default_factory=dict, metadata={"path": True}).
    """
    return field(default=default, metadata={"path": True})
