"""Sites that send all outsiders to another site are left out, but only if that is certain."""

import json

import pytest
from conftest import DEMO, FakeClient, OfflineResolver, group_xml, panorama, rule

from exposure_inventory import pipeline, snapshot
from exposure_inventory.collectors import akamai_redirect
from exposure_inventory.config import load_config
from exposure_inventory.netset import IPSet
from exposure_inventory.report import html_report

NOW = "2026-01-01T00:00:00+00:00"
HOST = "old.example.com"
TRUSTED = IPSet.parse("203.0.113.0/24")


def to(name="www.example.com"):
    return {"name": "redirect", "options": {"destinationHostname": "OTHER", "destinationHostnameOther": name}}


def plus(destination, **options):
    return {"name": "redirectplus", "options": {"enabled": True, "destination": destination, **options}}


def when(kind, operator="", values=(), **options):
    return {"name": kind, "options": {"matchOperator": operator, "values": list(values), **options}}


OUTSIDE = when("clientIp", "IS_NOT_ONE_OF", ["203.0.113.0/25", "203.0.113.200"])
CLIENT = when("requestType", "IS", value="CLIENT_REQ")
HTTP = when("requestProtocol", value="HTTP")


def tree(*behaviors, criteria=(), must="all", children=()):
    child = {"name": "R", "criteria": list(criteria), "criteriaMustSatisfy": must, "behaviors": list(behaviors)}
    return {"name": "default", "children": [child, *children]}


def forced(rules, host=HOST, include=lambda i: ("", {})):
    return akamai_redirect.forced(list(akamai_redirect.find(rules, str, include)), host, TRUSTED)


@pytest.mark.parametrize(
    "rules,destination,audience",
    [
        ({"name": "default", "behaviors": [to()]}, "www.example.com", "everyone"),
        (tree(to()), "www.example.com", "everyone"),
        (tree(plus("https://WWW.example.com/x?y=1")), "www.example.com", "everyone"),
        (tree(to(), criteria=[OUTSIDE]), "www.example.com", akamai_redirect.OUTSIDERS),
        (tree(to(), criteria=[OUTSIDE, CLIENT]), "www.example.com", akamai_redirect.OUTSIDERS),
        (tree(to(), criteria=[when("path", "MATCHES_ONE_OF", ["/*"])]), "www.example.com", "everyone"),
        (tree(to(), criteria=[when("hostname", "IS_ONE_OF", ["old.*", "x.test"])]), "www.example.com", "everyone"),
        (tree(to(), criteria=[when("hostname", "IS_NOT_ONE_OF", ["www.example.com"])]), "www.example.com", "everyone"),
        (tree(to(), criteria=[HTTP, OUTSIDE], must="any"), "www.example.com", akamai_redirect.OUTSIDERS),
        (
            tree(
                {"name": "redirect", "options": {"destinationHostname": "SIBLING", "destinationHostnameSibling": "www"}}
            ),
            "www.example.com",
            "everyone",
        ),
        # A conditional redirect elsewhere in the property does not let anyone in.
        (tree(to(), children=[tree(plus("/home"), criteria=[HTTP])]), "www.example.com", "everyone"),
    ],
)
def test_forced(rules, destination, audience):
    result = forced(rules)
    assert (result["destination"], result["audience"], result["note"]) == (destination, audience, "")


@pytest.mark.parametrize(
    "rules",
    [
        tree(),
        tree(
            {"name": "redirect", "options": {"destinationHostname": "SAME_AS_REQUEST", "destinationProtocol": "HTTPS"}}
        ),
        tree(to(HOST)),
        tree(plus("/login")),
        tree(plus("https://{{builtin.AK_HOST}}/x")),
        tree(plus("https://www.example.com/", enabled=False)),
        tree(plus("https://www.example.com/"), children=[tree(plus("", enabled=False), criteria=[HTTP])]),
        tree(to(), criteria=[HTTP]),
        tree(to(), criteria=[when("path", "MATCHES_ONE_OF", ["/old/*"])]),
        tree(to(), criteria=[when("path", "DOES_NOT_MATCH_ONE_OF", ["/health"])]),
        tree(to(), criteria=[when("hostname", "IS_ONE_OF", ["other.example.com"])]),
        tree(to(), criteria=[when("clientIp", "IS_NOT_ONE_OF", ["203.0.113.0/24", "8.8.8.8"])]),
        tree(to(), criteria=[when("clientIp", "IS_ONE_OF", ["8.8.8.0/24"])]),
        tree(to(), criteria=[when("clientIp", "IS_NOT_ONE_OF", ["{{user.X}}"])]),
        tree(to(), criteria=[OUTSIDE, when("userAgent", "IS_ONE_OF", ["*bot*"])]),
        tree(children=[tree(to(), criteria=[HTTP])]),
        tree({"name": "edgeRedirector", "options": {"enabled": True}}),
    ],
)
def test_not_forced(rules):
    assert forced(rules) is None


def test_wildcard_hostname_with_an_exception_is_not_forced():
    rules = tree(to("www.other.test"), criteria=[when("hostname", "IS_NOT_ONE_OF", ["app.example.com"])])
    assert forced(rules, "*.example.com") is None and forced(rules, "*.example.org")


def test_include_inherits_the_conditions_around_it():
    include = {"name": "include", "options": {"id": "7"}}
    trees = {"7": ("Inc", {"name": "default", "behaviors": [to()]})}
    assert forced(tree(include), include=trees.get)["rule"] == "include Inc: default"
    assert forced(tree(include, criteria=[HTTP]), include=trees.get) is None


def test_forgeable_client_address_is_pointed_out():
    condition = when("clientIp", "IS_NOT_ONE_OF", ["203.0.113.0/24"], useHeaders=False)
    assert "X-Forwarded-For" in forced(tree(to(), criteria=[condition]))["note"]


@pytest.fixture
def go(tmp_path):
    """The 'www' site of the demo, which is open to everyone, gets the given property rules."""

    def run(rules, firewall=None, settings="", record="www.example.com.edgekey.net.", kind="CNAME"):
        data = json.loads((DEMO / "akamai.json").read_text())
        origin = {"name": "origin", "options": {"hostname": "origin-www.example.com"}}
        data["/papi/v1/properties/prp_1/versions/3/rules"] = {"rules": {**rules, "behaviors": [origin]}}
        for item in data["/config-dns/v2/zones/example.com/recordsets"]["recordsets"]:
            if item["name"] == "www.example.com":
                item.update(type=kind, rdata=[record])
        firewall = firewall or rule("akamai", "192.0.2.0/24", "198.51.100.10")
        (tmp_path / "pan.xml").write_text(panorama(group_xml("DG", firewall)))
        (tmp_path / "c.yaml").write_text(
            f"firewall: {{xml_path: pan.xml}}\nakamai: {{origin_access_ranges: [192.0.2.0/24]{settings}}}\n"
            "trusted_public_ranges: [203.0.113.0/24]\nowned_public_ranges: [198.51.100.0/24]\n"
        )
        config = load_config(tmp_path / "c.yaml")
        report = pipeline.run(config, NOW, client=FakeClient(data), resolver=OfflineResolver())
        _, changes, stale = snapshot.apply(report["assets"], snapshot.load(tmp_path / "none"), NOW, set())
        report = json.loads(json.dumps(pipeline.finish(report, changes, stale)))
        html = html_report.render(report)
        status = {a["name"]: a["status"] for a in report["assets"]}
        return report, status.get("www.example.com"), status["origin-www.example.com"], html

    return run


AWAY = to("www.site.test")


@pytest.mark.parametrize("criteria", [[], [OUTSIDE]])
def test_site_is_left_out_but_listed(go, criteria):
    report, site, origin, html = go(tree(AWAY, criteria=criteria))
    assert (site, origin) == (None, "restricted")
    (item,) = report["excluded_redirects"]
    assert (item["name"], item["destination"], item["rule"]) == ("www.example.com", "www.site.test", "default > R")
    assert 'id="redirects"' in html and "www.site.test" in html


def test_partial_redirect_changes_nothing(go):
    report, site, origin, html = go(tree(AWAY, criteria=[HTTP]))
    assert (site, origin) == ("exposed_via_akamai", "exposed_via_akamai")
    assert not report["excluded_redirects"] and 'id="redirects"' not in html


def test_open_origin_is_still_reported(go):
    open_origin = rule("open", "any", "198.51.100.10")
    # Trusted visitors get a real site, which others can reach around the redirect.
    assert go(tree(AWAY, criteria=[OUTSIDE]), open_origin)[1:3] == ("exposed_direct", "exposed_direct")
    # Nobody gets a site here, so only the origin itself matters.
    assert go(tree(AWAY), open_origin)[1:3] == (None, "exposed_direct")


def test_redirect_has_no_effect_if_dns_does_not_point_to_akamai(go):
    open_origin = rule("open", "any", "198.51.100.10")
    report, site, _, _ = go(tree(AWAY), open_origin, record="198.51.100.10", kind="A")
    assert site == "exposed_direct" and not report["excluded_redirects"]


def test_setting_keeps_the_sites(go):
    report, site, _, _ = go(tree(AWAY), settings=", exclude_redirecting_sites: false")
    assert site == "exposed_via_akamai" and not report["excluded_redirects"]


def test_edge_redirector_is_pointed_out(go):
    report, site, _, _ = go(tree({"name": "edgeRedirector", "options": {"enabled": True}}))
    asset = next(a for a in report["assets"] if a["name"] == "www.example.com")
    assert site == "exposed_via_akamai" and any("Edge Redirector" in r for r in asset["roles"])
