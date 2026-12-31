import copy

import pytest
import requests
from conftest import FakeClient

from exposure_inventory.collectors import akamai_appsec, akamai_dns, akamai_property
from exposure_inventory.collectors.akamai_client import AkamaiError, ApiClient
from exposure_inventory.config import AkamaiConfig
from exposure_inventory.netset import IPSet

ON = {"applyNetworkLayerControls": True}
BLOCK_ALL = "blockAllTrafficExceptAllowedIPs"
POLICY = "/appsec/v1/configs/1/versions/2/security-policies/p/ip-geo-firewall"
EXPORT = "/appsec/v1/export/configs/1/versions/2"
LIST = "/network-list/v2/network-lists/L"


@pytest.fixture
def appsec():
    """A configuration that is correctly restricted; tests break one thing at a time."""
    return copy.deepcopy(
        {
            "/appsec/v1/configs": {
                "configurations": [
                    {"id": 1, "name": "W", "productionVersion": 2, "productionHostnames": ["h.example.com"]}
                ]
            },
            EXPORT: {
                "selectedHosts": ["h.example.com"],
                "securityPolicies": [
                    {"id": "p", "name": "P", "securityControls": ON, "ipGeoFirewall": {"block": BLOCK_ALL}}
                ],
                "matchTargets": {
                    "websiteTargets": [
                        {
                            "id": 9,
                            "hostnames": ["h.example.com"],
                            "filePaths": ["/*"],
                            "securityPolicy": {"policyId": "p"},
                            "effectiveSecurityControls": ON,
                        }
                    ]
                },
            },
            POLICY: {"block": BLOCK_ALL, "ipControls": {"allowedIPNetworkLists": {"networkList": ["L"]}}},
            LIST: {"name": "Office", "type": "IP", "productionActivationStatus": "ACTIVE", "list": ["203.0.113.0/24"]},
        }
    )


def verdict(data, host="h.example.com"):
    result = akamai_appsec.collect(FakeClient(data), IPSet.parse("203.0.113.0/24"))
    found = result.for_host(host)
    return found[0].state if found else None


def target(data):
    return data[EXPORT]["matchTargets"]["websiteTargets"][0]


def policy(data):
    return data[EXPORT]["securityPolicies"][0]


def test_restricted(appsec):
    assert verdict(appsec) == "restricted"


@pytest.mark.parametrize(
    "change,expected",
    [
        (lambda d: d[LIST]["list"].append("8.8.8.8"), "open"),
        (lambda d: d[LIST].update(productionActivationStatus="MODIFIED"), "review"),
        (lambda d: d[LIST].pop("productionActivationStatus"), "review"),
        (lambda d: d[LIST].update(elementCount=50), "review"),
        (lambda d: d.pop(LIST), "review"),
        (lambda d: d[POLICY].update(asnControls={"allowedIPNetworkLists": {"networkList": ["ASN"]}}), "review"),
        (lambda d: policy(d).update(securityControls={"applyNetworkLayerControls": False}), "open"),
        (lambda d: policy(d)["ipGeoFirewall"].update(block="blockSpecificIPGeo"), "open"),
        (lambda d: target(d).update(effectiveSecurityControls={"applyNetworkLayerControls": False}), "open"),
        (lambda d: target(d).update(filePaths=["/admin/*"]), "review"),
        (lambda d: target(d).update(fileExtensions=["jpg"]), "review"),
        (lambda d: target(d).update(isNegativePathMatch=True), "review"),
        (lambda d: target(d).update(hostnames=["other.example.com"]), "open"),
        (lambda d: target(d).update(hostnames=["*.example.com"]), "restricted"),
        (lambda d: target(d).pop("hostnames"), "restricted"),
        (lambda d: target(d).update(securityPolicy={"policyId": "missing"}), "review"),
        (lambda d: d.pop(EXPORT), "review"),
        (lambda d: d[EXPORT]["matchTargets"].update(apiTargets=[{"securityPolicy": {"policyId": "x"}}]), "review"),
    ],
)
def test_anything_less_than_a_full_restriction(appsec, change, expected):
    change(appsec)
    assert verdict(appsec) == expected


def test_bypass_list_outside_trusted_range(appsec):
    target(appsec)["bypassNetworkLists"] = [{"id": "B"}]
    appsec["/network-list/v2/network-lists/B"] = {
        "name": "B",
        "productionActivationStatus": "ACTIVE",
        "list": ["9.9.9.9"],
    }
    assert verdict(appsec) == "open"


def test_custom_ip_rule_goes_to_review(appsec):
    policy(appsec)["ipGeoFirewall"]["block"] = "blockSpecificIPGeo"
    policy(appsec)["customRuleActions"] = [{"id": 5, "action": "deny"}]
    appsec[EXPORT]["customRules"] = [
        {"id": 5, "conditions": [{"type": "ipMatch", "positiveMatch": False, "value": ["203.0.113.1"]}]}
    ]
    assert verdict(appsec) == "review"


def test_configuration_without_production_version_is_ignored(appsec):
    appsec["/appsec/v1/configs"]["configurations"][0].pop("productionVersion")
    assert verdict(appsec) is None


def test_dns_alias_delegation_and_partial_failure():
    data = akamai_dns.collect(
        FakeClient(
            {
                "/config-dns/v2/zones": {
                    "zones": [
                        {"zone": "example.com", "type": "PRIMARY"},
                        {"zone": "example.org", "type": "ALIAS", "target": "example.com"},
                        {"zone": "broken.com", "type": "SECONDARY", "tsigKey": {"secret": "TOPSECRET"}},
                    ]
                },
                "/config-dns/v2/zones/example.com/recordsets": {
                    "recordsets": [
                        {"name": "WWW.example.com", "type": "A", "rdata": ["198.51.100.1"]},
                        {"name": "sub.example.com", "type": "NS", "rdata": ["ns.other.net."]},
                    ]
                },
            }
        )
    )
    assert {(r.name, r.zone) for r in data.records if r.type == "A"} == {
        ("www.example.com", "example.com"),
        ("www.example.org", "example.org"),
    }
    assert data.failed and any("broken.com" in w for w in data.warnings)
    assert any("delegated" in w for w in data.warnings)
    assert "TOPSECRET" not in str(vars(data))


def test_property_origins_variables_includes_and_buckets():
    base = "/papi/v1/properties/prp_1"
    rules = {
        "name": "default",
        "variables": [{"name": "PMUSER_HOST", "value": "o1.example.com"}],
        "behaviors": [
            {"name": "origin", "options": {"originType": "CUSTOMER", "hostname": "{{user.PMUSER_HOST}}"}},
            {"name": "include", "options": {"id": "7"}},
        ],
        "children": [
            {"name": "Media", "behaviors": [{"name": "origin", "options": {"originType": "NET_STORAGE"}}]},
            {"name": "Dynamic", "behaviors": [{"name": "origin", "options": {"hostname": "{{builtin.AK_HOST}}"}}]},
            {
                "name": "Office only",
                "criteria": [
                    {"name": "clientIp", "options": {"matchOperator": "IS_NOT_ONE_OF", "values": ["203.0.113.1"]}}
                ],
                "behaviors": [{"name": "denyAccess", "options": {}}],
            },
        ],
    }
    data = akamai_property.collect(
        FakeClient(
            {
                "/papi/v1/groups": {"groups": {"items": [{"groupId": "g", "contractIds": ["c"]}]}},
                "/papi/v1/properties": {
                    "properties": {
                        "items": [
                            {
                                "propertyId": "prp_1",
                                "propertyName": "P",
                                "productionVersion": 4,
                                "contractId": "c",
                                "groupId": "g",
                                "propertyType": "HOSTNAME_BUCKET",
                            },
                            {"propertyId": "prp_2", "propertyName": "Inactive", "productionVersion": None},
                        ]
                    }
                },
                f"{base}/hostnames": {
                    "hostnames": {
                        "totalItems": 2,
                        "items": [
                            {"cnameFrom": "a.example.com", "productionCnameTo": "a.edgekey.net"},
                            {"cnameFrom": "staging.example.com", "stagingCnameTo": "x"},
                        ],
                    }
                },
                f"{base}/versions/4/rules": {"rules": rules},
                "/papi/v1/includes/inc_7": {"includes": {"items": [{"includeName": "Inc", "productionVersion": 2}]}},
                "/papi/v1/includes/inc_7/versions/2/rules": {
                    "rules": {
                        "name": "default",
                        "behaviors": [{"name": "origin", "options": {"hostname": "o2.example.com"}}],
                    }
                },
            }
        )
    )
    assert len(data.properties) == 1 and not data.failed
    prop = data.properties[0]
    assert prop.hostnames == {"a.example.com": "a.edgekey.net"}
    assert [o["hostname"] for o in prop.origins] == ["o1.example.com", "", "", "o2.example.com"]
    assert prop.origins[2]["unresolved"] == "{{builtin.AK_HOST}}"
    assert prop.ip_conditions[0]["rule"] == "default > Office only"


@pytest.fixture
def client(tmp_path):
    (tmp_path / "edgerc").write_text(
        "[default]\nclient_secret = SECRETVALUE\nhost = akab-test.luna.akamaiapis.net\n"
        "access_token = akab-a\nclient_token = akab-c\n"
    )
    return ApiClient(AkamaiConfig(edgerc_path=str(tmp_path / "edgerc")), sleep=lambda s: None)


def respond(client, monkeypatch, *responses):
    sent, queue = [], list(responses)

    def send(request, **kwargs):
        sent.append(request)
        status, body = queue.pop(0)
        response = requests.Response()
        response.status_code, response._content, response.request, response.url = status, body, request, request.url
        return response

    monkeypatch.setattr(client._session.get_adapter("https://"), "send", send)
    return sent


def test_client_signs_and_retries(client, monkeypatch):
    sent = respond(client, monkeypatch, (503, b""), (429, b""), (200, b'{"ok": 1}'))
    assert client.get("/x", a="b") == {"ok": 1}
    assert len(sent) == 3 and sent[0].headers["Authorization"].startswith("EG1-HMAC-SHA256")
    assert sent[0].method == "GET" and sent[0].url == "https://akab-test.luna.akamaiapis.net/x?a=b"


def test_client_errors_do_not_leak_credentials(client, monkeypatch):
    respond(client, monkeypatch, (403, b"denied"))
    with pytest.raises(AkamaiError, match="read permissions") as error:
        client.get("/x")
    assert "SECRETVALUE" not in str(error.value)


def test_missing_credentials(tmp_path):
    with pytest.raises(AkamaiError, match="Cannot read Akamai credentials"):
        ApiClient(AkamaiConfig(edgerc_path=str(tmp_path / "none")))
