"""Every exposed system shows the applications and ports that outsiders can use."""

import copy

import pytest
from conftest import DEMO, OfflineResolver, group_xml, panorama, rule

from exposure_inventory import pipeline, snapshot
from exposure_inventory.config import load_config
from exposure_inventory.report import html_report

OBJECTS = """
<application-group><entry name="web"><members><member>ssl</member><member>inner</member></members></entry>
  <entry name="inner"><members><member>web-browsing</member><member>web</member></members></entry></application-group>
<application-filter><entry name="games"><category><member>media</member></category></entry></application-filter>
<service><entry name="alt"><protocol><tcp><port>8443,9000-9010</port></tcp></protocol></entry></service>
<service-group><entry name="ports"><members><member>service-https</member><member>alt</member></members></entry></service-group>
<address><entry name="app"><fqdn>app.example.com</fqdn></entry></address>"""


@pytest.fixture
def go(env):
    def run(rules, hosts=None):
        e = env(panorama(group_xml("DG", rules), OBJECTS), hosts)
        report = pipeline.run(e.config, "2026-01-01T00:00:00+00:00", resolver=e.resolver)
        return report, {a["id"]: a for a in report["assets"]}

    return run


@pytest.mark.parametrize(
    "application,service,text",
    [
        ("any", "any", "any application on any port"),
        ("ssh", "application-default", "ssh on default ports"),
        ("ssl", "service-https", "ssl on tcp/443"),
        ("web", "ports", "ssl, web-browsing on tcp/443, tcp/8443, tcp/9000-9010"),
        ("games", "any", "games (application filter) on any port"),
        ("ssl", "undefined", "ssl on undefined"),
    ],
)
def test_text(go, application, service, text):
    _, assets = go(rule("r", application=application, service=service))
    (item,) = assets["address:198.51.100.10"]["exposed_services"]
    assert item["text"] == text and item["effect"] == "exposed" and item["found_in"] == ["Rule 'r'"]


def test_rules_are_combined_and_trusted_ones_left_out(go):
    rules = (
        rule("a", application="ssl", service="service-https")
        + rule("b", "8.8.8.8", application="ssl", service="service-https")
        + rule("c", application="ssh", service="application-default")
        + rule("office", "203.0.113.0/24", application="ms-rdp")
    )
    asset = go(rules)[1]["address:198.51.100.10"]
    assert [(s["text"], s["found_in"]) for s in asset["exposed_services"]] == [
        ("ssh on default ports", ["Rule 'c'"]),
        ("ssl on tcp/443", ["Rule 'a'", "Rule 'b'"]),
    ]
    assert go(rule("office", "203.0.113.0/24"))[1]["address:198.51.100.10"]["exposed_services"] == []


@pytest.mark.parametrize("addresses", [["10.0.0.5", "198.51.100.10"], ["198.51.100.10", "10.0.0.5"]])
def test_host_with_a_private_and_a_public_address(go, addresses):
    """The internet cannot use the rule for the private address, but it can for the public one."""
    _, assets = go(rule("r", destination="app", application="ssl"), {"app.example.com": addresses})
    assert [s["text"] for s in assets["host:app.example.com"]["exposed_services"]] == ["ssl on any port"]


def test_newly_opened_service_is_a_change(go):
    before, _ = go(rule("r", application="ssl"))
    after, _ = go(rule("r", application=["ssl", "ssh"]))
    now = "2026-01-02T00:00:00+00:00"
    state, _, _ = snapshot.apply(before["assets"], {"version": 1, "last_run": None, "assets": {}}, now, set())
    old_format = copy.deepcopy(state)
    for entry in old_format["assets"].values():
        del entry["record"]["exposed_services"]
    assert not snapshot.apply(copy.deepcopy(after["assets"]), old_format, now, set())[1]["changed"]
    _, changes, stale = snapshot.apply(after["assets"], state, now, set())
    assert changes["changed"][0]["details"] == {
        "exposed_services": {"before": ["ssl on any port"], "after": ["ssl, ssh on any port"]}
    }
    html = html_report.render(pipeline.finish(after, changes, stale))
    assert '<span class="services">ssl, ssh on any port</span>' in html


def test_long_lists_are_shortened_in_the_overview():
    services = [{"effect": "exposed", "text": f"app{i} on any port"} for i in range(6)]
    services.append({"effect": "review", "text": "other"})
    assert html_report.service_summary({"exposed_services": services}).endswith("app3 on any port; 2 more")
    assert html_report.service_summary({"exposed_services": services[-1:]}) == "other (needs review)"
    assert html_report.service_summary({"exposed_services": []}) == ""


def test_services_behind_akamai():
    config = load_config(DEMO / "config.yaml")
    report = pipeline.run(config, "2026-01-01T00:00:00+00:00", resolver=OfflineResolver(hosts=config.dns.hosts))
    assets = {a["name"]: a["exposed_services"] for a in report["assets"]}
    (item,) = assets["www.example.com"]
    assert (item["text"], item["effect"]) == ("ssl on tcp/443", "akamai_only")
    assert assets["intranet.example.com"] == []  # Akamai admits only the trusted range
    assert [s["text"] for s in assets["vpn.example.com"]] == ["GlobalProtect portal"]
