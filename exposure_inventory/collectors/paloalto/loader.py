"""Obtains the Panorama configuration from a file or, read-only, from the XML API."""

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path

import requests
from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from ..base import SourceError


class FirewallConfigError(SourceError):
    pass


def load(config, verify_tls=True):
    """Returns (config element, source description)."""
    if config.source == "api":
        data, source = _fetch(config, verify_tls)
    else:
        path = Path(config.xml_path)
        try:
            data = path.read_bytes()
            modified = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
        except OSError as exc:
            raise FirewallConfigError(f"Cannot read firewall configuration: {exc}") from exc
        source = {"origin": str(path), "file_modified": modified.isoformat(timespec="seconds")}
    root = parse(data)
    source.update(
        sha256=hashlib.sha256(data).hexdigest(),
        loaded_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        panos_version=root.get("detail-version") or root.get("version") or "",
    )
    return root, source


def parse(data):
    try:
        root = ElementTree.fromstring(data)
    except (ElementTree.ParseError, DefusedXmlException, ValueError) as exc:
        raise FirewallConfigError(f"The firewall configuration is not valid XML: {exc}") from exc
    if root.tag == "response":
        if root.get("status") == "error":
            raise FirewallConfigError("The file contains a PAN-OS API error response, not a configuration")
        root = root.find("./result/config")
    if root is None or root.tag != "config":
        raise FirewallConfigError("No <config> element found in the firewall configuration")
    if root.find("./devices/entry/device-group/entry") is None:
        if root.find("./devices/entry/vsys") is not None:
            raise FirewallConfigError(
                "This is a standalone firewall configuration. Export the running configuration from "
                "Panorama instead; rules pushed by Panorama are not in a firewall's own export."
            )
        raise FirewallConfigError("The configuration contains no Panorama device groups")
    return root


def _fetch(config, verify_tls):
    key = os.environ.get(config.api_key_env, "")
    if not key:
        raise FirewallConfigError(f"Set the {config.api_key_env} environment variable to a Panorama API key")
    try:
        response = requests.get(
            f"https://{config.api_host}/api/",
            params={"type": "export", "category": "configuration"},
            headers={"X-PAN-KEY": key},
            verify=verify_tls and (config.api_ca_bundle or True),
            timeout=(10, 300),
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        raise FirewallConfigError(f"Cannot reach Panorama at {config.api_host}: {type(exc).__name__}") from exc
    if response.status_code != 200:
        raise FirewallConfigError(f"Panorama returned HTTP {response.status_code}")
    return response.content, {"origin": f"Panorama API at {config.api_host}"}
