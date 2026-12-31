"""Read-only access to the Akamai APIs."""

import json
import time
from configparser import Error as ConfigParserError
from pathlib import Path
from urllib.parse import urlencode

import requests
from akamai.edgegrid import EdgeGridAuth, EdgeRc

from .base import SourceError


class AkamaiError(SourceError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class ApiClient:
    """Issues signed GET requests. There is deliberately no way to send any other method."""

    RETRY_STATUS = frozenset({429, 500, 502, 503, 504})

    def __init__(self, config, sleep=time.sleep):
        try:
            edgerc = EdgeRc(config.edgerc_path)
            host = edgerc.get(config.edgerc_section, "host")
            auth = EdgeGridAuth.from_edgerc(edgerc, config.edgerc_section)
        except (ConfigParserError, OSError, KeyError) as exc:
            raise AkamaiError(
                f"Cannot read Akamai credentials from section '{config.edgerc_section}' of "
                f"{config.edgerc_path}: {type(exc).__name__}"
            ) from exc
        self._base = f"https://{host.strip().strip('/')}"
        self._switch_key = config.account_switch_key
        self._sleep = sleep
        self._verify = config.verify_tls
        self._session = requests.Session()
        self._session.auth = auth
        self._session.headers["Accept"] = "application/json"
        self.origin = f"Akamai API at {host}"

    def get(self, path, **params):
        if self._switch_key:
            params["accountSwitchKey"] = self._switch_key
        attempts = 4
        for attempt in range(attempts):
            last = attempt == attempts - 1
            try:
                # Session.verify would be overruled by REQUESTS_CA_BUNDLE, so this is set for each request.
                response = self._session.get(
                    self._base + path,
                    params=params,
                    timeout=(10, 120),
                    allow_redirects=False,
                    verify=self._verify,
                )
            except requests.RequestException as exc:
                # A rejected certificate will be rejected again.
                if last or isinstance(exc, requests.exceptions.SSLError):
                    raise AkamaiError(f"GET {path} failed: {type(exc).__name__}") from exc
                self._sleep(2**attempt)
                continue
            if response.status_code in self.RETRY_STATUS and not last:
                delay = response.headers.get("Retry-After", "")
                self._sleep(min(int(delay), 60) if delay.isdigit() else 2**attempt)
                continue
            if response.status_code != 200:
                hint = " (check the API client's read permissions)" if response.status_code in (401, 403) else ""
                raise AkamaiError(f"GET {path} returned HTTP {response.status_code}{hint}", response.status_code)
            try:
                return response.json()
            except ValueError as exc:
                raise AkamaiError(f"GET {path} did not return JSON") from exc


class FileClient:
    """Serves saved responses from a JSON file of the form {"/path?query": response}."""

    def __init__(self, path):
        try:
            self._data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise AkamaiError(f"Cannot read saved Akamai data: {exc}") from exc
        self.origin = f"Saved Akamai data in {path}"

    def get(self, path, **params):
        for key in (f"{path}?{urlencode(sorted(params.items()))}", path):
            if key in self._data:
                return self._data[key]
        raise AkamaiError(f"GET {path} returned HTTP 404 (not in saved data)", 404)


def create_client(config):
    return FileClient(config.data_path) if config.source == "file" else ApiClient(config)
