"""What a rule allows for one address must not be reported for the whole range around it."""

import pytest
from conftest import group_xml, panorama, rule

from exposure_inventory import pipeline
from exposure_inventory.models import NatRule
from exposure_inventory.netset import IPSet

ONE = rule("one", "any", "198.51.100.7")


def nat(original, translated):
    return f"""<entry name="n"><from><member>External</member></from><destination><member>{original}</member></destination>
      <destination-translation><translated-address>{translated}</translated-address></destination-translation></entry>"""


BIDIRECTIONAL = """<entry name="n"><from><member>DMZ</member></from><to><member>External</member></to>
  <source><member>10.0.0.0/24</member></source><source-translation><static-ip><translated-address>198.51.100.0/24
  </translated-address><bi-directional>yes</bi-directional></static-ip></source-translation></entry>"""


@pytest.fixture
def go(env):
    def run(rules, nats=""):
        e = env(panorama(group_xml("DG", rules, nat=nats)))
        report = pipeline.run(e.config, "2026-01-01T00:00:00+00:00", resolver=e.resolver)
        return report, {a["id"].split(":")[1]: a for a in report["assets"]}

    return run


@pytest.mark.parametrize("nats", [nat("198.51.100.0/24", "10.0.0.0/24"), BIDIRECTIONAL])
def test_nat_range_adds_only_what_rules_allow(go, nats):
    _, assets = go(ONE, nats)
    assert set(assets) == {"198.51.100.7"}
    assert assets["198.51.100.7"]["internal_systems"] == ["10.0.0.7"]


def test_nat_address_covered_by_a_wider_rule_is_still_added(go):
    _, assets = go(rule("wide", "any", "198.51.100.0/24"), nat("198.51.100.9", "10.0.0.9"))
    assert assets["198.51.100.9"]["status"] == "exposed_direct"
    _, assets = go(rule("wide", "any", "any"), nat("198.51.100.0/24", "10.0.0.0/24"))
    assert assets["198.51.100.0/24"]["status"] == "exposed_direct"


def test_restricted_range_with_one_exposed_address(go):
    _, assets = go(ONE + rule("office", "203.0.113.0/24", "198.51.100.0/24"))
    whole, part = assets["198.51.100.0/24"], assets["198.51.100.7"]
    assert (whole["status"], part["status"]) == ("restricted", "exposed_direct")
    # The range as a whole cannot be declared out of scope while a part of it is exposed.
    assert not whole["potentially_out_of_scope"] and "wider access" in whole["roles"][0]
    assert part["id"] in whole["related_assets"] and whole["id"] in part["related_assets"]
    assert len(whole["evidence"]["firewall_rules"]) == 1 and len(part["evidence"]["firewall_rules"]) == 2


def test_rule_that_covers_the_range_in_pieces_applies_to_all_of_it(go):
    halves = ["198.51.100.0/25", "198.51.100.128/25"]
    _, assets = go(rule("halves", "any", halves) + rule("office", "203.0.113.0/24", "198.51.100.0/24"))
    assert assets["198.51.100.0/24"]["status"] == "exposed_direct"


def test_address_with_a_short_mask_is_explained(go):
    report, assets = go(rule("r", "any", "198.51.100.7/24"))
    assert set(assets) == {"198.51.100.0/24"}
    assert any("matches all of 198.51.100.0/24" in w for w in report["sources"]["firewall"]["warnings"])
    chain = assets["198.51.100.0/24"]["evidence"]["firewall_rules"][0]["matched_through"][0]
    assert "matches all of 198.51.100.0/24" in chain[0]["detail"]
    report, _ = go(rule("r", "any", ["198.51.100.7/32", "198.51.100.0/24", "198.51.100.8"]))
    assert not any("matches all" in w for w in report["sources"]["firewall"]["warnings"])


def test_one_to_one_nat_maps_ranges_by_position():
    rule = NatRule("n", ["any"], IPSet.parse("198.51.0.0/16"), IPSet.parse("10.1.0.0/16"))
    assert rule.translate(IPSet.parse("198.51.5.0/24")) == ["10.1.5.0/24"]
    assert rule.translate(IPSet.parse("198.51.5.7")) == ["10.1.5.7"]
