"""Renders the report as one self-contained HTML file."""

import base64
import hashlib
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markupsafe import Markup

HERE = Path(__file__).parent

STATUS_LABELS = {
    "exposed_direct": "Exposed directly",
    "exposed_via_akamai": "Exposed via Akamai",
    "needs_review": "Needs review",
    "restricted": "Restricted",
    "no_exposure_found": "No exposure found",
}
KIND_LABELS = {
    "host": "Hostname",
    "address": "Address",
    "broad": "Broad rule",
    "unresolved": "Unresolved object",
    "firewall_service": "Firewall service",
}
CATEGORY_LABELS = {
    "exposed": "Allows outside sources",
    "akamai_only": "Allows Akamai only",
    "uncertain_source": "Source could not be determined",
    "trusted_only": "Trusted range only",
    "private_only": "Private sources only",
    "private_partner_only": "Private partner sources only (excluded)",
}

SCRIPT = """
(function () {
  var rows = Array.prototype.slice.call(document.querySelectorAll('[data-asset]'));
  var search = document.getElementById('search');
  var filters = Array.prototype.slice.call(document.querySelectorAll('select[data-filter]'));
  var count = document.getElementById('count');
  var status = document.querySelector('select[data-filter=status]');
  function matches(row, filter) {
    if (filter === status && !filter.value) { return row.dataset.status !== 'restricted'; }
    return !filter.value || filter.value === 'all' || row.dataset[filter.dataset.filter] === filter.value;
  }
  function apply() {
    var words = search.value.toLowerCase().split(/\\s+/).filter(Boolean), shown = 0, restricted = 0;
    rows.forEach(function (row) {
      var found = words.every(function (w) { return row.dataset.search.indexOf(w) !== -1; });
      var failed = filters.filter(function (f) { return !matches(row, f); });
      row.hidden = !found || failed.length > 0;
      if (!row.hidden) { shown += 1; }
      if (found && !status.value && failed.length === 1 && failed[0] === status) { restricted += 1; }
    });
    count.textContent = shown + ' of ' + rows.length + ' shown' +
      (restricted ? ' (' + restricted + ' restricted hidden)' : '');
  }
  function reveal() {
    var target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (!target) { return; }
    if (target.hidden) {
      search.value = '';
      filters.forEach(function (f) { f.value = ''; });
      if (target.dataset.status === 'restricted') { status.value = 'all'; }
      apply();
    }
    for (var node = target; node; node = node.parentElement) {
      if (node.tagName === 'DETAILS') { node.open = true; }
    }
    target.scrollIntoView();
  }
  search.addEventListener('input', apply);
  filters.forEach(function (f) { f.addEventListener('change', apply); });
  Array.prototype.forEach.call(document.querySelectorAll('button[data-status]'), function (button) {
    button.addEventListener('click', function () {
      status.value = button.dataset.status;
      apply();
      document.getElementById('assets').scrollIntoView();
    });
  });
  window.addEventListener('hashchange', reveal);
  apply();
  reveal();
}());
"""


def anchor(identifier):
    """A stable, safe element ID for an asset name that may contain any character."""
    return "a-" + hashlib.sha256(identifier.encode()).hexdigest()[:16]


def chain_text(chain):
    parts = []
    for item in chain:
        text = item["name"]
        extra = ", ".join(filter(None, (item["type"], item.get("scope"))))
        detail = f": {item['detail']}" if item.get("detail") and item["detail"] != item["name"] else ""
        parts.append(f"{text} ({extra}){detail}")
    return " \u2192 ".join(parts)


EFFECT_LABELS = {
    "exposed": "",
    "akamai_only": " (through Akamai)",
    "review": " (needs review)",
}


def service_summary(asset, limit=4):
    """The most exposed services of an asset, short enough for the list."""
    services = asset.get("exposed_services", [])
    worst = [s for s in services if s["effect"] == services[0]["effect"]]
    texts = [s["text"] if len(s["text"]) <= 120 else s["text"][:117] + "..." for s in worst[:limit]]
    more = [f"{len(worst) - limit} more"] if len(worst) > limit else []
    return "; ".join(texts + more) + EFFECT_LABELS[worst[0]["effect"]] if worst else ""


def aliases(asset):
    """Hostnames listed as part of this asset."""
    return [i.removeprefix("host:") for i in asset.get("grouped", []) if i.startswith("host:")]


def _search_text(asset, evidence):
    words = [
        asset["name"],
        asset["owner"],
        asset["notes"],
        *asset["addresses"],
        *asset["internal_systems"],
        *asset["tags"],
        *asset["roles"],
        *asset["dns_chain"],
        *aliases(asset),
        *(s["text"] for s in asset.get("exposed_services", [])),
    ]
    words += [evidence["firewall_rules"].get(r["id"], {}).get("name", "") for r in asset["evidence"]["firewall_rules"]]
    for kind, field in (("akamai_properties", "name"), ("akamai_waf", "config_name"), ("nat_rules", "name")):
        words += [evidence[kind].get(i, {}).get(field, "") for i in asset["evidence"][kind]]
    return " ".join(dict.fromkeys(w.lower() for w in words if w))


def render(report):
    environment = Environment(
        loader=FileSystemLoader(HERE), autoescape=True, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True
    )
    environment.filters.update(anchor=anchor, chain=chain_text, service_summary=service_summary, aliases=aliases)
    digest = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    evidence = report["evidence"]
    everything = report["assets"] + report["suppressed_assets"]
    used = {i for a in everything for i in a["evidence"]["dns_records"]}
    excluded = report["excluded_external_hosts"] + report["excluded_redirects"]
    used |= {i for host in excluded for i in host["dns_records"]}
    return environment.get_template("template.html.j2").render(
        report=report,
        evidence=evidence,
        status_labels=STATUS_LABELS,
        kind_labels=KIND_LABELS,
        category_labels=CATEGORY_LABELS,
        effect_labels=EFFECT_LABELS,
        names={a["id"]: a["name"] for a in everything},
        search={a["id"]: _search_text(a, evidence) for a in everything},
        dns_records=[r for i, r in evidence["dns_records"].items() if i in used],
        script=Markup(SCRIPT),  # noqa: S704 - a constant without report data
        script_hash=digest,
    )
