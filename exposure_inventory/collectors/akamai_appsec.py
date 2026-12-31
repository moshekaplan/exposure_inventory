"""Decides, per hostname, whether Akamai's WAF limits access to the trusted range."""

from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from ..models import evidence_id
from ..netset import RFC1918, IPSet
from ..resolver import normalize
from . import akamai_redirect
from .akamai_client import AkamaiError

RESTRICTED = "restricted"
OPEN = "open"
REVIEW = "review"
SEVERITY = {OPEN: 2, REVIEW: 1, RESTRICTED: 0}


@dataclass
class NetworkList:
    id: str
    list_id: str
    name: str = ""
    type: str = ""
    version: int | None = None
    production_status: str = ""
    elements: list = field(default_factory=list)
    outside_trusted: list = field(default_factory=list)
    problem: str = ""

    def to_evidence(self):
        shown = self.elements[:500]
        return {**vars(self), "elements": shown, "element_count": len(self.elements)}


@dataclass
class HostProtection:
    """The verdict of one security configuration for one hostname."""

    id: str
    hostname: str
    config_id: int
    config_name: str
    config_version: int
    state: str
    reasons: list
    targets: list
    network_lists: list

    def to_evidence(self):
        return dict(vars(self))


@dataclass
class AppSecData:
    protections: list = field(default_factory=list)
    network_lists: dict = field(default_factory=dict)
    configurations: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    failed: bool = False
    _index: dict | None = None

    def for_host(self, hostname):
        if self._index is None:
            self._index = {}
            for protection in self.protections:
                self._index.setdefault(protection.hostname, []).append(protection)
        patterns = [h for h in self._index if "*" in h and h != hostname and fnmatchcase(hostname, h)]
        return self._index.get(hostname, []) + [p for h in patterns for p in self._index[h]]


def _host_matches(pattern, hostname):
    return pattern == hostname or ("*" in pattern and fnmatchcase(hostname, pattern))


def collect(client, trusted, properties=()):
    """Also reads the network lists that redirects in the given properties refer to."""
    collector = _Collector(client, trusted)
    data = collector.run()
    collector.read_property_lists(properties)
    return data


class _Collector:
    def __init__(self, client, trusted):
        self._client = client
        self._trusted = trusted
        self.data = AppSecData()

    def run(self):
        for config in self._client.get("/appsec/v1/configs").get("configurations", []):
            version = config.get("productionVersion")
            if not version:
                continue
            summary = {"id": config["id"], "name": config.get("name", ""), "version": version, "complete": False}
            self.data.configurations.append(summary)
            hostnames = [normalize(h) for h in config.get("productionHostnames", [])]
            try:
                export = self._client.get(f"/appsec/v1/export/configs/{config['id']}/versions/{version}")
                hostnames = [normalize(h) for h in export.get("selectedHosts") or hostnames]
                policies = {p["id"]: self._policy(summary, p, export) for p in export.get("securityPolicies", [])}
            except AkamaiError as exc:
                self.data.failed = True
                self.data.warnings.append(f"Security configuration '{summary['name']}' could not be read: {exc}")
                for host in hostnames:
                    self._add(summary, host, REVIEW, ["The security configuration could not be read"], [], [])
                continue
            for host in hostnames:
                self._protect(summary, host, export.get("matchTargets") or {}, policies)
            summary["complete"] = True
        return self.data

    def _add(self, summary, host, state, reasons, targets, lists):
        self.data.protections.append(
            HostProtection(
                evidence_id("waf", summary["id"], summary["version"], host),
                host,
                summary["id"],
                summary["name"],
                summary["version"],
                state,
                list(dict.fromkeys(reasons)),
                targets,
                sorted(set(lists)),
            )
        )

    def _protect(self, summary, host, match_targets, policies):
        applicable, reasons, lists = [], [], []
        for target in sorted(match_targets.get("websiteTargets") or [], key=lambda t: t.get("sequence", 0)):
            patterns = [normalize(h) for h in target.get("hostnames") or []]
            if patterns and not any(_host_matches(p, host) for p in patterns):
                continue
            policy_id = (target.get("securityPolicy") or {}).get("policyId", "")
            verdict = self._target(target, policies.get(policy_id))
            applicable.append(
                {
                    "match_target": target.get("id"),
                    "policy_id": policy_id,
                    "policy": verdict["name"],
                    "mode": verdict["mode"],
                    "paths": target.get("filePaths") or ["/*"],
                    "covers_all_requests": self._covers_everything(target),
                    "state": verdict["state"],
                    "reasons": verdict["reasons"],
                }
            )
            reasons += verdict["reasons"]
            lists += verdict["lists"]
        if not applicable:
            return self._add(
                summary, host, OPEN, ["No match target applies a security policy to this hostname"], [], []
            )

        states = {t["state"] for t in applicable}
        if states == {RESTRICTED}:
            state = RESTRICTED
            if not any(t["covers_all_requests"] for t in applicable):
                state = REVIEW
                reasons.append("The IP restriction covers only some paths of this hostname")
            elif self._open_api_targets(match_targets, policies):
                state = REVIEW
                reasons.append("The configuration also has API match targets without an IP restriction")
        elif states == {OPEN}:
            state = OPEN
        else:
            state = REVIEW
            reasons.append("Match targets for this hostname have different IP restrictions")
        self._add(summary, host, state, reasons, applicable, lists)

    @staticmethod
    def _covers_everything(target):
        paths = target.get("filePaths") or []
        return (
            not target.get("fileExtensions") and not target.get("isNegativePathMatch") and (not paths or "/*" in paths)
        )

    def _open_api_targets(self, match_targets, policies):
        return any(
            self._target(t, policies.get((t.get("securityPolicy") or {}).get("policyId")))["state"] != RESTRICTED
            for t in match_targets.get("apiTargets") or []
        )

    def _target(self, target, policy):
        if policy is None:
            return {
                "name": "",
                "mode": "",
                "state": REVIEW,
                "lists": [],
                "reasons": ["The match target refers to an unknown security policy"],
            }
        verdict = {**policy, "reasons": list(policy["reasons"]), "lists": list(policy["lists"])}
        controls = target.get("effectiveSecurityControls") or {}
        if controls.get("applyNetworkLayerControls") is False and verdict["state"] != OPEN:
            verdict["state"] = OPEN
            verdict["reasons"].append(f"IP/Geo controls are off for match target {target.get('id')}")
        if verdict["state"] != OPEN:
            bypass = [b["id"] for b in target.get("bypassNetworkLists") or []]
            state, reasons, lists = self._check_lists(bypass, "bypass list")
            verdict["lists"] += lists
            verdict["reasons"] += reasons
            verdict["state"] = max(verdict["state"], state, key=SEVERITY.get)
        return verdict

    def _policy(self, summary, policy, export):
        """Evaluates a policy's IP/Geo Firewall on its own, before match-target settings."""
        name = policy.get("name", policy["id"])
        firewall = policy.get("ipGeoFirewall") or {}
        mode = firewall.get("block", "")
        result = {"name": name, "mode": mode, "state": OPEN, "reasons": [], "lists": []}
        reasons = result["reasons"]
        if not (policy.get("securityControls") or {}).get("applyNetworkLayerControls"):
            reasons.append(f"Policy '{name}': IP/Geo Firewall is turned off")
        elif mode != "blockAllTrafficExceptAllowedIPs":
            reasons.append(f"Policy '{name}': IP/Geo Firewall does not block all other addresses")
        else:
            # The export omits ASN exceptions and the block action, so read the policy itself.
            detail = self._client.get(
                f"/appsec/v1/configs/{summary['id']}/versions/{summary['version']}"
                f"/security-policies/{policy['id']}/ip-geo-firewall"
            )
            exported = (firewall.get("ipControls") or {}).get("allowedIPNetworkLists") or {}
            allowed = (detail.get("ipControls") or {}).get("allowedIPNetworkLists") or {}
            ids = list(dict.fromkeys((allowed.get("networkList") or []) + (exported.get("networkList") or [])))
            state, list_reasons, result["lists"] = self._check_lists(ids, "allow list")
            reasons += list_reasons
            extra = self._outside(exported.get("additional") or [])
            if extra:
                state = OPEN
                reasons.append(f"Policy '{name}' allows addresses outside the trusted range: {', '.join(extra[:5])}")
            if ((detail.get("asnControls") or {}).get("allowedIPNetworkLists") or {}).get("networkList"):
                state = max(state, REVIEW, key=SEVERITY.get)
                reasons.append(f"Policy '{name}' also allows whole networks by AS number")
            if not str(detail.get("blockAllAction", "deny")).startswith("deny"):
                state = OPEN
                reasons.append(f"Policy '{name}' does not deny other addresses")
            result["state"] = state
            if state == RESTRICTED:
                reasons.append(f"Policy '{name}' blocks all addresses outside the trusted range")
        if result["state"] == OPEN and self._custom_ip_rules(policy, export):
            result["state"] = REVIEW
            reasons.append(f"Policy '{name}' has a custom deny rule based on client addresses; check it manually")
        return result

    @staticmethod
    def _custom_ip_rules(policy, export):
        denied = {
            a.get("id") for a in policy.get("customRuleActions") or [] if str(a.get("action", "")).startswith("deny")
        }
        return any(
            rule.get("id") in denied
            and any(
                str(c.get("type", "")).lower().startswith(("ip", "clientip", "networklist"))
                and c.get("positiveMatch") is False
                for c in rule.get("conditions") or []
            )
            for rule in export.get("customRules") or []
        )

    def _outside(self, elements):
        outside = []
        for element in elements:
            try:
                if not IPSet.parse(element).issubset(self._trusted | RFC1918):
                    outside.append(element)
            except ValueError:
                outside.append(element)
        return outside

    def _check_lists(self, list_ids, role):
        state, reasons, evidence = RESTRICTED, [], []
        for list_id in list_ids:
            item = self._network_list(list_id)
            evidence.append(item.id)
            label = f"{role} '{item.name or list_id}'"
            if item.problem:
                current = REVIEW
                reasons.append(f"The {label} could not be read")
            elif item.outside_trusted:
                current = OPEN
                reasons.append(
                    f"The {label} includes addresses outside the trusted range: {', '.join(item.outside_trusted[:5])}"
                )
            elif item.production_status != "ACTIVE":
                current = REVIEW
                reasons.append(
                    f"The {label} differs from what is active in production "
                    f"(status: {item.production_status or 'unknown'})"
                )
            else:
                current = RESTRICTED
            state = max(state, current, key=SEVERITY.get)
        return state, reasons, evidence

    def read_property_lists(self, properties):
        wanted = [(p, names) for p in properties for names in akamai_redirect.list_names(p.redirect_steps)]
        if not wanted:
            return
        # The sites stay in the inventory if this fails, so it does not make the security data incomplete.
        failed = self.data.failed
        try:
            ids = {}
            for item in self._client.get("/network-list/v2/network-lists").get("networkLists", []):
                for key in {item["uniqueId"].lower(), item.get("name", "").strip().lower()}:
                    ids.setdefault(key, []).append(item["uniqueId"])
            for prop, names in wanted:
                self._read_property_list(prop, names, ids)
        except AkamaiError as exc:
            self.data.warnings.append(f"The network lists used by properties could not be read: {exc}")
        self.data.failed = failed

    def _read_property_list(self, prop, names, ids):
        addresses = IPSet()
        # A list's name can have spaces, which also separate the names.
        for name in [names] if names.lower() in ids else names.replace(",", " ").split():
            found = ids.get(name.lower(), [])
            if len(found) != 1:
                problem = "matches several lists" if found else "was not found"
                self.data.warnings.append(f"Network list '{name}' in property '{prop.name}' {problem}")
                return
            item = self._network_list(found[0])
            prop.network_lists = sorted({*prop.network_lists, item.id})
            if item.problem:
                return
            if item.type != "IP" or item.production_status != "ACTIVE":
                self.data.warnings.append(
                    f"Network list '{name}' in property '{prop.name}' cannot be used "
                    f"(type: {item.type or 'unknown'}, production status: {item.production_status or 'unknown'})"
                )
                return
            try:
                addresses = addresses | IPSet.parse(*item.elements)
            except ValueError as exc:
                self.data.warnings.append(f"Network list '{name}' has an entry that is not an address: {exc}")
                return
        prop.list_addresses[names] = addresses

    def _network_list(self, list_id):
        if list_id not in self.data.network_lists:
            item = NetworkList(evidence_id("netlist", list_id), list_id)
            try:
                raw = self._client.get(
                    f"/network-list/v2/network-lists/{list_id}", includeElements="true", extended="true"
                )
                item.name, item.type = raw.get("name", ""), raw.get("type", "")
                item.version = raw.get("syncPoint")
                item.production_status = raw.get("productionActivationStatus", "")
                item.elements = [str(e) for e in raw.get("list") or []]
                if raw.get("elementCount", len(item.elements)) > len(item.elements):
                    item.problem = "Akamai returned only part of the list"
                item.outside_trusted = self._outside(item.elements)
            except AkamaiError as exc:
                self.data.failed = True
                item.problem = str(exc)
                self.data.warnings.append(f"Network list '{list_id}' could not be read: {exc}")
            self.data.network_lists[list_id] = item
        return self.data.network_lists[list_id]
