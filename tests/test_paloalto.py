import pytest
from conftest import group_xml, panorama, rule

from exposure_inventory import policy
from exposure_inventory.collectors import paloalto
from exposure_inventory.collectors.paloalto import loader
from exposure_inventory.collectors.paloalto.objects import TagFilterError, evaluate_tag_filter
from exposure_inventory.netset import IPSet


def address(name, value, kind="ip-netmask", tag=""):
    tags = f"<tag><member>{tag}</member></tag>" if tag else ""
    return f'<entry name="{name}"><{kind}>{value}</{kind}>{tags}</entry>'


def group(name, *names):
    return f'<entry name="{name}"><static>{"".join(f"<member>{n}</member>" for n in names)}</static></entry>'


def collect(env, xml, hosts=None, **kwargs):
    e = env(xml, hosts, **kwargs)
    return read(e)


def read(e):
    settings = e.config.firewalls[0]
    return policy.analyze(
        paloalto.collect(settings.options, settings, e.resolver), settings, e.config, IPSet.parse("192.0.2.0/24")
    )


def categories(data):
    return {r.name: r.category for r in data.rules}


@pytest.mark.parametrize(
    "source,expected",
    [
        ("any", "exposed"),
        ("8.8.8.8", "exposed"),
        ("8.8.8.0-8.8.8.9", "exposed"),
        ("0.0.0.0/0", "exposed"),
        ("10.0.0.0/7", "exposed"),  # only partly RFC1918
        ("203.0.112.0/23", "exposed"),  # only partly trusted
        ("2001:db8::/32", "exposed"),
        ("US", "exposed"),
        ("203.0.113.7", "trusted_only"),
        ("198.51.100.7", "trusted_only"),  # owned_public_ranges
        (["203.0.113.0/24", "198.51.100.0/24", "10.0.0.0/8"], "trusted_only"),
        (["203.0.113.0/24", "198.51.100.0/24", "8.8.8.8"], "exposed"),
        ("192.0.2.5", "akamai_only"),
        ("192.168.1.0/24", "private_only"),
        ("panw-known-ip-list", "uncertain_source"),
    ],
)
def test_source_categories(env, source, expected):
    assert categories(collect(env, panorama(group_xml("DG", rule("r", source))))) == {"r": expected}


def test_mixed_sources_match_on_the_outside_part(env):
    data = collect(env, panorama(group_xml("DG", rule("r", ["10.0.0.1", "203.0.113.1", "8.8.8.8"]))))
    assert data.rules[0].category == "exposed"
    assert data.rules[0].external_source.to_strings() == ["8.8.8.8"]


def test_negated_source(env):
    negate = "<negate-source>yes</negate-source>"
    data = collect(env, panorama(group_xml("DG", rule("r", "10.0.0.0/8", extra=negate))))
    assert data.rules[0].category == "exposed"


def test_only_enabled_allow_rules_from_configured_zones(env):
    rules = (
        rule("yes")
        + rule("any-zone", from_zone="any")
        + rule("inside", from_zone="Internal")
        + rule("denied", action="deny", destination="198.51.100.77")
        + rule("off", extra="<disabled>yes</disabled>")
        + rule("wrong-case", from_zone="external")
    )
    assert set(categories(collect(env, panorama(group_xml("DG", rules))))) == {"yes", "any-zone"}


def test_private_partner_setting(env):
    xml = panorama(group_xml("DG", rule("p", "10.1.0.0/16", from_zone="Partner") + rule("e", "10.1.0.0/16")))
    assert categories(collect(env, xml)) == {"p": "private_partner_only", "e": "private_only"}
    data = collect(env, xml, firewall="  exclude_private_partner_sources: false")
    assert categories(data) == {"p": "exposed", "e": "private_only"}


def test_private_partner_setting_still_excludes_trusted_range(env):
    xml = panorama(group_xml("DG", rule("p", "203.0.113.0/24", from_zone="Partner")))
    assert categories(collect(env, xml, firewall="  exclude_private_partner_sources: false")) == {"p": "trusted_only"}


def test_nested_group_and_fqdn_keep_the_full_chain(env):
    shared = (
        f"<address>{address('h', 'partner.example.net', 'fqdn')}</address>"
        f"<address-group>{group('outer', 'inner')}{group('inner', 'h')}</address-group>"
    )
    data = collect(
        env, panorama(group_xml("DG", rule("r", "outer")), shared), {"partner.example.net": ["9.9.9.9", "2001:db8::9"]}
    )
    leaf = data.rules[0].source.leaves[0]
    assert [dict(s)["name"] for s in leaf.chain] == ["outer", "inner", "h", "partner.example.net"]
    assert leaf.addresses.to_strings() == ["9.9.9.9", "2001:db8::9"]
    assert data.rules[0].category == "exposed"


def test_fqdn_resolving_to_trusted_range(env):
    shared = f"<address>{address('h', 'office.example.net', 'fqdn')}</address>"
    data = collect(env, panorama(group_xml("DG", rule("r", "h")), shared), {"office.example.net": ["203.0.113.9"]})
    assert data.rules[0].category == "trusted_only"


def test_unresolvable_fqdn_source_is_uncertain(env):
    shared = f"<address>{address('h', 'gone.example.net', 'fqdn')}</address>"
    assert categories(collect(env, panorama(group_xml("DG", rule("r", "h")), shared))) == {"r": "uncertain_source"}


def test_circular_group_is_reported_not_fatal(env):
    shared = f"<address-group>{group('a', 'b')}{group('b', 'a')}</address-group>"
    data = collect(env, panorama(group_xml("DG", rule("r", "a")), shared))
    assert data.rules[0].category == "uncertain_source"
    assert "contains itself" in data.rules[0].source.leaves[0].unresolved


def test_dynamic_group(env):
    shared = (
        f"<address>{address('web', '8.8.4.4', tag='web')}{address('db', '8.8.8.8', tag='db')}</address>"
        "<address-group><entry name='dag'><dynamic><filter>'web' or 'mail'</filter></dynamic></entry></address-group>"
    )
    source = collect(env, panorama(group_xml("DG", rule("r", "dag")), shared)).rules[0].source
    assert source.listed.to_strings() == ["8.8.4.4"]
    assert len(source.unresolved) == 1


@pytest.mark.parametrize(
    "expression,expected",
    [
        ("'a'", True),
        ("a and b", True),
        ("'a' and 'x'", False),
        ("'x' or 'b'", True),
        ("'x' or 'a' and 'b'", True),
        ("('x' or 'a') and 'y'", False),
        ("'with space' or \"a\"", True),
    ],
)
def test_tag_filter(expression, expected):
    assert evaluate_tag_filter(expression, {"a", "b"}) is expected


@pytest.mark.parametrize("expression", ["", "'a' and", "('a'", "'a' 'b'", "not 'a'"])
def test_bad_tag_filter(expression):
    with pytest.raises(TagFilterError):
        evaluate_tag_filter(expression, {"a"})


HIERARCHY = '<entry name="Parent"/><entry name="Child"><parent-dg>Parent</parent-dg></entry><entry name="Other"/>'


def test_every_top_level_device_group_inherits_shared(env):
    shared = f"<address>{address('src', '8.8.8.8')}</address>"
    groups = group_xml("Parent") + group_xml("Child", rule("c", "src")) + group_xml("Other", rule("o", "src"))
    assert categories(collect(env, panorama(groups, shared, HIERARCHY))) == {"c": "exposed", "o": "exposed"}


def test_overridden_object_is_evaluated_per_device_group(env):
    """A parent's rule uses the child's version of an object on the child's firewalls."""
    parent = group_xml("Parent", rule("r", "src"), objects=f"<address>{address('src', '10.0.0.1')}</address>")
    child = group_xml("Child", objects=f"<address>{address('src', '8.8.8.8')}</address>")
    xml = panorama(parent + child + group_xml("Other"), hierarchy=HIERARCHY)
    found = {tuple(r.applies_to): r.category for r in collect(env, xml).rules}
    assert found == {("Parent",): "private_only", ("Child",): "exposed"}
    data = collect(env, xml, firewall="  ancestor_objects_take_precedence: true")
    assert {tuple(r.applies_to): r.category for r in data.rules} == {("Parent", "Child"): "private_only"}


def test_rule_order_and_deny_coverage(env):
    groups = (
        group_xml("Parent", rule("deny-all", action="deny", to_zone="any", destination="any"), post=rule("parent-post"))
        + group_xml("Child", rule("child-pre"), post=rule("child-post"))
        + group_xml("Other", rule("other"))
    )
    rules = {
        r.name: r
        for r in collect(env, panorama(groups, hierarchy=HIERARCHY), firewall="  device_groups: [Child]").rules
    }
    assert [n for n, r in sorted(rules.items(), key=lambda i: i[1].order)] == ["child-pre", "child-post", "parent-post"]
    assert rules["child-pre"].fully_blocked


def test_narrow_deny_does_not_block(env):
    rules = rule("deny-one", "8.8.8.8", action="deny") + rule("r")
    found = collect(env, panorama(group_xml("DG", rules))).rules[0]
    assert found.earlier_denies[0]["coverage"] == "possible" and not found.fully_blocked


def test_deny_in_one_device_group_does_not_block_shared_rule_elsewhere(env):
    shared = f"<post-rulebase><security><rules>{rule('shared-rule')}</rules></security></post-rulebase>"
    deny = rule("deny", action="deny", to_zone="any", destination="any")
    for order in ((group_xml("A", deny), group_xml("B")), (group_xml("B"), group_xml("A", deny))):
        found = collect(env, panorama("".join(order), shared)).rules[0]
        assert sorted(found.applies_to) == ["A", "B"] and not found.fully_blocked


def test_interzone_default_changed_to_allow(env):
    override = (
        "<post-rulebase><default-security-rules><rules><entry name='interzone-default'><action>allow</action>"
        "</entry></rules></default-security-rules></post-rulebase>"
    )
    assert categories(collect(env, panorama(group_xml("DG"), override))) == {"interzone-default": "exposed"}


def test_nat_single_range_and_bidirectional(env):
    nat = """
      <entry name="one"><from><member>External</member></from><to><member>External</member></to><source><member>any</member></source>
        <destination><member>198.51.100.10</member></destination>
        <destination-translation><translated-address>10.0.0.10</translated-address></destination-translation></entry>
      <entry name="range"><from><member>any</member></from><to><member>External</member></to><source><member>any</member></source>
        <destination><member>198.51.100.16/28</member></destination>
        <destination-translation><translated-address>10.0.0.16/28</translated-address></destination-translation></entry>
      <entry name="static"><from><member>DMZ</member></from><to><member>External</member></to><source><member>10.0.0.50</member></source>
        <destination><member>any</member></destination><source-translation><static-ip>
        <translated-address>198.51.100.50</translated-address><bi-directional>yes</bi-directional></static-ip></source-translation></entry>
      <entry name="off"><disabled>yes</disabled><from><member>any</member></from><destination><member>198.51.100.60</member></destination>
        <destination-translation><translated-address>10.0.0.60</translated-address></destination-translation></entry>"""
    rules = {n.name: n for n in collect(env, panorama(group_xml("DG", nat=nat))).nat_rules}
    assert set(rules) == {"one", "range", "static"}
    range_nat = rules["range"]
    assert range_nat.translate(IPSet.parse("198.51.100.20")) == ["10.0.0.20"]
    assert rules["static"].original.to_strings() == ["198.51.100.50"]
    assert rules["static"].translated.to_strings() == ["10.0.0.50"]


def test_services_expand_through_groups(env):
    shared = (
        "<service><entry name='s1'><protocol><tcp><port>80,8000-8010</port></tcp></protocol></entry></service>"
        "<service-group><entry name='sg'><members><member>s1</member><member>service-https</member></members></entry></service-group>"
    )
    data = collect(env, panorama(group_xml("DG", rule("r", service="sg")), shared))
    assert data.rules[0].ports == [("tcp", 80, 80), ("tcp", 443, 443), ("tcp", 8000, 8010)]


def test_zone_typo_is_reported_with_a_hint(env):
    data = collect(env, panorama(group_xml("DG", rule("r", from_zone="EXTERNAL"))))
    assert any("Did you mean 'EXTERNAL'?" in w for w in data.warnings)


def test_api_response_wrapper_is_accepted():
    xml = panorama(group_xml("DG"))
    assert loader.parse(f'<response status="success"><result>{xml}</result></response>').tag == "config"


@pytest.mark.parametrize(
    "xml,message",
    [
        ("not xml", "not valid XML"),
        ("<other/>", "No <config>"),
        ('<response status="error"/>', "error response"),
        ("<config><devices><entry><vsys/></entry></devices></config>", "standalone firewall"),
        ('<!DOCTYPE x [<!ENTITY a "b">]><config>&a;</config>', "not valid XML"),
    ],
)
def test_unusable_files(xml, message):
    with pytest.raises(paloalto.FirewallConfigError, match=message):
        loader.parse(xml)


def test_unknown_device_group(env):
    with pytest.raises(paloalto.FirewallConfigError, match="Unknown device group"):
        collect(env, panorama(group_xml("DG")), firewall="  device_groups: [Nope]")


def test_api_source_verifies_tls_and_keeps_key_out_of_url(env, monkeypatch):
    e = env(panorama(group_xml("DG")), firewall="  source: api\n  api_host: pano.example.com")
    calls = {}

    class Response:
        status_code, content = 200, panorama(group_xml("DG", rule("r"))).encode()

    def get(url, **kwargs):
        calls.update(kwargs, url=url)
        return Response

    monkeypatch.setattr(loader.requests, "get", get)
    with pytest.raises(paloalto.FirewallConfigError, match="PANORAMA_API_KEY"):
        read(e)
    monkeypatch.setenv("PANORAMA_API_KEY", "secret-key")
    assert categories(read(e)) == {"r": "exposed"}
    assert calls["verify"] is True and calls["headers"] == {"X-PAN-KEY": "secret-key"}
    assert "secret-key" not in calls["url"] + str(calls["params"])


@pytest.mark.parametrize("members", ["203.0.113.0/24", "10.0.0.0/8", "8.8.8.8", ""])
@pytest.mark.parametrize("name", ["Offices", "US"])
def test_any_region_counts_as_an_untrusted_source(env, name, members):
    """Even one defined in Panorama that lists only trusted or private addresses."""
    listed = f"<member>{members}</member>" if members else ""
    shared = f"<region><entry name='{name}'><address>{listed}</address></entry></region>"
    for source in (name, [name, "203.0.113.0/24"]):
        data = collect(env, panorama(group_xml("DG", rule("r", source)), shared))
        assert categories(data) == {"r": "exposed"}


@pytest.mark.parametrize("region", ["Offices", "US"])
def test_deny_rule_is_not_assumed_to_cover_a_whole_region(env, region):
    shared = "<region><entry name='Offices'><address><member>8.8.8.8</member></address></entry></region>"
    rules = rule("deny", "8.8.8.8", "any", to_zone="any", action="deny") + rule("r", region)
    data = collect(env, panorama(group_xml("DG", rules), shared))
    (found,) = data.rules
    assert not found.fully_blocked and found.earlier_denies[0]["coverage"] == "possible"
