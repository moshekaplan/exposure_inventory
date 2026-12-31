"""Live DNS is slow, so only names that can affect the result may be looked up."""

import dns.resolver
from conftest import OfflineResolver, group_xml, panorama, rule

from exposure_inventory import pipeline
from exposure_inventory.config import load_config
from exposure_inventory.resolver import Resolver


def test_only_needed_names_are_looked_up(tmp_path):
    names = ("used", "grouped", "source", "denied", "nat", "unused", "disabled", "inside", "inside-nat")
    objects = "".join(f"<entry name='{n}'><fqdn>{n}.fw.test</fqdn></entry>" for n in names)
    group = "<entry name='g'><static><member>grouped</member></static></entry>"
    shared = f"<address>{objects}</address><address-group>{group}</address-group>"
    outside = "<member>External</member>"
    disabled = rule("off", "any", "disabled").replace("</entry>", "<disabled>yes</disabled></entry>")
    inside = rule("in", "any", "inside").replace(outside, "<member>Inside</member>", 1)
    assert "<disabled>" in disabled and "<member>Inside</member>" in inside
    rules = rule("a", "source", "used") + rule("b", "any", "g") + rule("c", "any", "denied", action="deny")

    def nat(name, zone):
        return (
            f"<entry name='{name}'><from><member>{zone}</member></from><destination><member>198.51.100.9</member>"
            f"</destination><destination-translation><translated-address>{name}</translated-address>"
            "</destination-translation></entry>"
        )

    group_config = group_xml("DG", rules + disabled + inside, nat=nat("nat", "External") + nat("inside-nat", "Inside"))
    (tmp_path / "p.xml").write_text(panorama(group_config, shared))
    (tmp_path / "zone").write_text(
        "local 60 IN A 198.51.100.7\nwww 60 IN CNAME local\nshop 60 IN CNAME shop.saas.test.\n"
        "cdn 60 IN CNAME x.edgekey.net.\n_k._domainkey 60 IN CNAME k.mailer.test.\n"
    )
    (tmp_path / "c.yaml").write_text(
        "firewall: {xml_path: p.xml}\nakamai: {enabled: false}\n"
        "dns_sources: [{type: zone_file, files: {example.com: zone}}]\n"
    )
    report = pipeline.run(load_config(tmp_path / "c.yaml"), "2026-01-01T00:00:00+00:00", resolver=OfflineResolver())
    expected = {f"{n}.fw.test" for n in ("used", "grouped", "source", "denied", "nat")}
    assert set(report["evidence"]["dns_lookups"]) == expected | {"shop.saas.test"}


def test_timeout_is_not_repeated_for_the_other_record_type(monkeypatch):
    queries = []

    def resolve(self, name, record_type, **options):
        queries.append(record_type)
        raise dns.resolver.LifetimeTimeout(timeout=5, errors=[])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)
    resolver = Resolver(["192.0.2.53"])
    assert resolver.resolve("a.test").status == "error"
    resolver.resolve("A.test.")
    assert queries == ["A"]
