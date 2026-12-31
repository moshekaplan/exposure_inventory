"""Certificates are checked unless the user turns that off, against a real server with an untrusted certificate."""

import http.server
import json
import shutil
import ssl
import subprocess
import threading
import warnings

import pytest
from conftest import group_xml, panorama, rule

from exposure_inventory import cli
from exposure_inventory.config import ConfigError, load_config

AKAMAI = {
    "/config-dns/v2/zones": {"zones": []},
    "/papi/v1/groups": {"groups": {}},
    "/appsec/v1/configs": {"configurations": []},
}


@pytest.fixture
def server(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("needs openssl to create a certificate")
    key, certificate = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(  # noqa: S603 - fixed arguments
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost"]
        + ["-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", certificate],
        check=True,
        capture_output=True,
    )

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?")[0]
            body = panorama(group_xml("DG", rule("r"))) if path == "/api/" else json.dumps(AKAMAI[path])
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *args):
            pass

    httpd = http.server.ThreadingHTTPServer(("localhost", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"localhost:{httpd.server_port}", certificate
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def run(tmp_path, server, monkeypatch):
    host, _ = server
    monkeypatch.setenv("PANORAMA_API_KEY", "k")
    (tmp_path / "edgerc").write_text(
        f"[default]\nhost = {host}\nclient_token = a\nclient_secret = b\naccess_token = c\n"
    )

    def go(*arguments, firewall=""):
        (tmp_path / "c.yaml").write_text(
            f"firewall: {{source: api, api_host: '{host}'{firewall}}}\nakamai: {{edgerc_path: edgerc}}\n"
            "owned_public_ranges: [198.51.100.0/24]\n"
        )
        code = cli.main(["-c", str(tmp_path / "c.yaml"), *arguments])
        report = json.loads((tmp_path / "reports" / "inventory-latest.json").read_text())
        return code, {k: s["status"] for k, s in report["sources"].items()}, report

    return go


def test_untrusted_certificate_is_rejected_by_default(run):
    code, sources, report = run()
    assert code == cli.EXIT_INCOMPLETE and set(sources.values()) == {"failed"}
    assert all("SSLError" in s["error"] for s in report["sources"].values())
    assert report["settings"]["tls_certificates_checked"] is True


@pytest.mark.parametrize("bundle_in_environment", [False, True])
def test_no_verify_ssl(run, monkeypatch, caplog, bundle_in_environment):
    if bundle_in_environment:
        import certifi

        monkeypatch.setenv("REQUESTS_CA_BUNDLE", certifi.where())
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        code, sources, report = run("--no-verify-ssl")
    assert code == cli.EXIT_OK and set(sources.values()) == {"ok"}
    assert "not secure" in caplog.text
    assert report["settings"]["tls_certificates_checked"] is False


def test_documented_alternatives(run, server, monkeypatch):
    assert run(firewall=", api_ca_bundle: cert.pem")[1]["firewall"] == "ok"
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(server[1]))
    assert set(run()[1].values()) == {"ok"}


@pytest.mark.parametrize("text", ["firewall: {xml_path: x, verify_tls: false}", "akamai: {verify_tls: false}"])
def test_it_cannot_be_turned_off_in_the_config_file(tmp_path, text):
    (tmp_path / "c.yaml").write_text(text if "firewall" in text else f"firewall: {{xml_path: x}}\n{text}")
    with pytest.raises(ConfigError, match="verify_tls"):
        load_config(tmp_path / "c.yaml")
