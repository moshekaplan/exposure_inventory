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
APPROVED = when("clientIp", "IS_ONE_OF", ["203.0.113.0/24", "10.0.0.0/8"])
PARTNER = when("clientIp", "IS_ONE_OF", ["203.0.113.0/24", "192.88.1.0/24"])


def tree(*behaviors, criteria=(), must="all", children=()):
    child = {"name": "R", "criteria": list(criteria), "criteriaMustSatisfy": must, "behaviors": list(behaviors)}
    return {"name": "default", "children": [child, *children]}


def forced(rules, host=HOST, include=lambda i: ("", {}), function=akamai_redirect.forced, lists=None):
    variables = {v["name"]: v["value"] for v in rules.get("variables", [])}
    return function(list(akamai_redirect.steps(rules, include)), variables, host, TRUSTED, lists or {})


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
        tree(plus("https://www.example.com/"), children=[tree(plus("", enabled=False), criteria=[PARTNER])]),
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


def test_redirect_that_is_switched_off_for_approved_addresses():
    rules = tree(plus("https://www.example.com/"), children=[tree(plus("", enabled=False), criteria=[APPROVED])])
    assert forced(rules)["audience"] == akamai_redirect.OUTSIDERS


def set_to(value, **options):
    basic = {"variableName": "PMUSER_OK", "valueSource": "EXPRESSION", "variableValue": value, "transform": "NONE"}
    return {"name": "setVariable", "options": {**basic, **options}}


def ok(operator, value="", **options):
    return when("matchVariable", operator, variableName="PMUSER_OK", variableExpression=value, **options)


def access_control(first, second, initial="no", start=()):
    """One rule sets a variable for approved addresses, the next one redirects depending on it."""
    children = [*start, tree(first[0], criteria=first[1]), tree(to(), criteria=second)]
    return {"name": "default", "variables": [{"name": "PMUSER_OK", "value": initial}], "children": children}


@pytest.mark.parametrize(
    "rules",
    [
        access_control((set_to("yes"), [APPROVED]), [ok("IS_NOT", "yes")]),
        access_control((set_to("YES"), [APPROVED]), [ok("IS", "No")]),
        access_control((set_to("yes"), [APPROVED]), [ok("IS_EMPTY")], initial=""),
        access_control((set_to("yes"), [APPROVED]), [ok("IS_NOT_ONE_OF", variableValues=["yes", "maybe"])]),
        access_control((set_to("deny"), [OUTSIDE]), [ok("IS", "de*", matchWildcard=True)]),
        access_control((set_to("yes"), [APPROVED]), [ok("IS_NOT", "yes")], "x", [tree(set_to("no"))]),
    ],
)
def test_access_control_with_a_variable(rules):
    result = forced(rules)
    assert (result["destination"], result["audience"]) == ("www.example.com", akamai_redirect.OUTSIDERS)


@pytest.mark.parametrize(
    "rules",
    [
        access_control((set_to("yes"), [PARTNER]), [ok("IS_NOT", "yes")]),
        access_control((set_to("yes"), [when("requestCookie", "IS")]), [ok("IS_NOT", "yes")]),
        access_control((set_to("", valueSource="EXTRACT"), []), [ok("IS_NOT", "yes")]),
        access_control((set_to("{{builtin.AK_HOST}}"), []), [ok("IS_NOT", "yes")]),
        access_control((set_to("no"), [APPROVED]), [ok("IS", "yes")]),
        access_control((set_to("no"), [APPROVED]), [when("matchVariable", "IS", variableName="AK_X")]),
        access_control((set_to("Yes"), []), [ok("IS", "yes", matchCaseSensitive=True)]),
    ],
)
def test_variable_that_may_let_outsiders_in(rules):
    assert forced(rules) is None


def test_destination_from_a_variable():
    rules = access_control((set_to("www.site.test"), []), [when("path", "MATCHES_ONE_OF", ["/x"])])
    rules["children"].append(tree(plus("https://{{user.PMUSER_OK}}/{{builtin.AK_PATH}}")))
    assert forced(rules)["destination"] == "www.site.test"


def test_approved_addresses_outside_the_trusted_range_are_named():
    def extra(rules):
        return forced(rules, function=akamai_redirect.also_admitted).to_strings()

    not_partner = when("clientIp", "IS_NOT_ONE_OF", ["203.0.113.0/24", "192.88.1.0/24"])
    assert extra(tree(to(), criteria=[not_partner])) == ["192.88.1.0/24"]
    assert extra(access_control((set_to("yes"), [PARTNER]), [ok("IS_NOT", "yes")])) == ["192.88.1.0/24"]
    assert extra(tree(to(), criteria=[OUTSIDE])) == []
    assert extra(tree(to(), criteria=[not_partner, HTTP])) == []
    assert extra(tree(to(), criteria=[PARTNER])) == []


@pytest.fixture
def go(tmp_path):
    """The 'www' site of the demo, which is open to everyone, gets the given property rules."""

    def run(rules, firewall=None, settings="", record="www.example.com.edgekey.net.", kind="CNAME", lists=()):
        data = json.loads((DEMO / "akamai.json").read_text())
        origin = {"name": "origin", "options": {"hostname": "origin-www.example.com"}}
        data["/papi/v1/properties/prp_1/versions/3/rules"] = {"rules": {**rules, "behaviors": [origin]}}
        for item in data["/config-dns/v2/zones/example.com/recordsets"]["recordsets"]:
            if item["name"] == "www.example.com":
                item.update(type=kind, rdata=[record])
        if lists:
            path = "/network-list/v2/network-lists"
            data |= {f"{path}/{item['uniqueId']}": item for item in lists}
            data[path] = {"networkLists": [data[f"{path}/100_OFFICE"], *lists]}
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


def test_approved_partner_addresses_are_explained(go):
    report, site, _, _ = go(tree(AWAY, criteria=[when("clientIp", "IS_NOT_ONE_OF", ["192.88.1.0/24"])]))
    asset = next(a for a in report["assets"] if a["name"] == "www.example.com")
    assert site == "exposed_via_akamai"
    assert any("192.88.1.0/24" in r and "trusted_public_ranges" in r for r in asset["reasons"])


def test_variables_stay_out_of_the_report(go):
    rules = access_control((set_to("s3cret"), [APPROVED]), [ok("IS", "no")], start=[tree(AWAY)])
    report, site, _, _ = go({**rules, "variables": [{"name": "PMUSER_KEY", "value": "t0psecret"}]})
    assert site is None and "s3cret" not in json.dumps(report) and "t0psecret" not in json.dumps(report)


LISTS = {"1_OFFICE 2_VPN": IPSet.parse("203.0.113.0/25", "10.0.0.0/8"), "3_PARTNER": IPSet.parse("192.88.1.0/24")}


def advanced(open_xml, close="</match:request.type>"):
    return {"name": "matchAdvanced", "options": {"description": "x", "openXml": open_xml, "closeXml": close}}


def client_not_in(names, result="false", extra="", tag="match:ip"):
    return advanced(
        f'<match:request.type value="CLIENT_REQ">\n<{tag} list-names="{names}" result="{result}"{extra}>',
        f"</{tag}></match:request.type>",
    )


@pytest.mark.parametrize(
    "criterion",
    [
        client_not_in("1_OFFICE 2_VPN"),
        client_not_in("1_OFFICE 2_VPN", "no", tag="match:Something.Else"),
        advanced(
            '<match:request.Type value="CLIENT_REQ" list-names="1_OFFICE 2_VPN" result="false">',
            "</match:request.Type>",
        ),
    ],
)
def test_advanced_match_with_network_lists(criterion):
    rules = tree(to(), criteria=[criterion])
    result = forced(rules, lists=LISTS)
    assert (result["audience"], result["note"]) == (akamai_redirect.OUTSIDERS, "")
    assert forced(rules, function=akamai_redirect.not_understood, lists=LISTS) == []


@pytest.mark.parametrize(
    "criterion,problem",
    [
        (client_not_in("1_OFFICE 2_VPN", "true"), None),  # Redirects the approved addresses only.
        (client_not_in("3_PARTNER"), None),
        (client_not_in("1_OFFICE 2_VPN", "maybe"), "'result'"),
        (client_not_in("9_GONE"), "9_GONE"),
        (client_not_in("1_OFFICE 2_VPN", extra=' odd="1"'), 'odd="1"'),
        (
            advanced('<match:request.type value="CLIENT_REQ"><match:uri.x>', "</match:uri.x></match:request.type>"),
            "uri.x",
        ),
        (advanced('<other:thing list-names="1_OFFICE 2_VPN" result="false">', "</other:thing>"), "other:thing"),
        (advanced('<match:request.type value="CLIENT_REQ">', ""), "XML"),
        (advanced('<match:ip list-names="1_OFFICE 2_VPN" result="false"/>', ""), "XML"),
        (advanced("", ""), "XML"),
        (advanced('<!DOCTYPE x [<!ENTITY a "b">]><match:ip>', "</match:ip>"), "XML"),
    ],
)
def test_advanced_match_that_is_not_certain(criterion, problem):
    rules = tree(to(), criteria=[criterion])
    assert forced(rules, lists=LISTS) is None
    problems = forced(rules, function=akamai_redirect.not_understood, lists=LISTS)
    assert (problem in problems[0]) if problem else not problems


def test_advanced_match_with_forwarded_addresses_is_pointed_out():
    rules = tree(to(), criteria=[client_not_in("1_OFFICE 2_VPN", extra=' use-xff="on"')])
    assert "use-xff" in forced(rules, lists=LISTS)["note"]


@pytest.mark.parametrize(
    "value,forgeable", [("connecting", False), ("CONNECTING_IP", False), ("both", True), ("connecting headers", True)]
)
def test_client_ip2_match(value, forgeable):
    criterion = client_not_in("1_OFFICE 2_VPN", extra=f' check-ips="{value}"', tag="match:client.ip2")
    result = forced(tree(to(), criteria=[criterion]), lists=LISTS)
    assert result["audience"] == akamai_redirect.OUTSIDERS and ("check-ips" in result["note"]) == forgeable


def network_list(list_id, name, *elements, kind="IP", status="ACTIVE"):
    return {
        "uniqueId": list_id,
        "name": name,
        "type": kind,
        "elementCount": len(elements),
        "productionActivationStatus": status,
        "list": list(elements),
    }


@pytest.mark.parametrize("names", ["100_OFFICE 5_VPN", "office5 vpn", "100_office", "Office addresses"])
def test_network_lists_are_read_by_id_or_name(go, names):
    lists = [network_list("5_VPN", "VPN", "203.0.113.7"), network_list("6_X", "office5", "203.0.113.8")]
    report, site, _, html = go(tree(AWAY, criteria=[client_not_in(names)]), lists=lists)
    assert site is None
    prop = report["evidence"]["akamai_properties"][report["excluded_redirects"][0]["property"]]
    assert prop["network_lists"] and all(f'href="#{i}"' in html for i in prop["network_lists"])


@pytest.mark.parametrize(
    "item,expected",
    [
        (network_list("5_VPN", "VPN", "192.88.1.0/24"), "192.88.1.0/24"),
        (network_list("5_VPN", "VPN", "203.0.113.7", status="PENDING"), "could not be used"),
        (network_list("5_VPN", "VPN", "US", kind="GEO"), "could not be used"),
        (network_list("7_OTHER", "Other", "203.0.113.7"), "could not be used"),
    ],
)
def test_network_list_that_keeps_the_site(go, item, expected):
    report, site, _, _ = go(tree(AWAY, criteria=[client_not_in("100_OFFICE 5_VPN")]), lists=[item])
    asset = next(a for a in report["assets"] if a["name"] == "www.example.com")
    assert site == "exposed_via_akamai" and any(expected in r for r in asset["reasons"])
    assert report["sources"]["akamai_appsec"]["status"] == "ok"
    if "used" in expected:
        assert report["sources"]["akamai_appsec"]["warnings"]


def test_unreadable_network_lists_keep_the_site(go):
    report, site, _, _ = go(tree(AWAY, criteria=[client_not_in("100_OFFICE")]))
    assert site == "exposed_via_akamai"
    assert any("network lists" in w for w in report["sources"]["akamai_appsec"]["warnings"])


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
