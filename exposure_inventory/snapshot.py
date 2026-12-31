"""Remembers assets between runs to provide first/last-seen dates and changes."""

import json
import os
import tempfile
from pathlib import Path

STATE_VERSION = 1
# Fields whose changes are worth reporting.
TRACKED = ("status", "addresses", "internal_systems")


class StateError(Exception):
    pass


def write_private(path, content):
    """Writes atomically with owner-only permissions, as reports describe the attack surface."""
    path = Path(path)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(content)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def load(path):
    path = Path(path)
    if not path.exists():
        return {"version": STATE_VERSION, "last_run": None, "assets": {}}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        if state["version"] != STATE_VERSION or not isinstance(state["assets"], dict):
            raise ValueError("unsupported format")
        return state
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise StateError(
            f"Cannot read {path}: {exc}. Restore it from a backup, or delete it to start a new "
            "history (first-seen dates will be lost)."
        ) from exc


def save(path, state):
    write_private(path, json.dumps(state, indent=1, sort_keys=True))


def _services(record):
    return [s["text"] for s in record["exposed_services"] if s["effect"] != "review"]


def _rule_ids(record):
    """Includes suppressed rules, because suppressing a rule does not change the firewall."""
    return sorted({r["id"] for r in record["evidence"]["firewall_rules"]} | set(record.get("suppressed_rules", [])))


def apply(records, state, now, incomplete_sources):
    """Adds history to the records.

    Returns (new state, changes, stale records). An asset that is missing while one of the sources
    that reported it was incomplete is kept as stale, because its absence proves nothing.
    Suppressed assets keep their history, but only starting or ending a suppression is a change.
    """
    previous = state["assets"]
    baseline = state["last_run"] is None
    current, stale = {}, []
    changes = {"baseline": baseline, "previous_run": state["last_run"], "new": [], "changed": [], "removed": []}

    # Addresses listed under a hostname, now or before. Moving there or back is not a change.
    grouped = {i for record in records for i in record.get("grouped", [])}
    known_since = {}
    for old in previous.values():
        for asset_id in [] if old.get("removed_at") else old["record"].get("grouped", []):
            known_since[asset_id] = min(old["first_seen"], known_since.get(asset_id, now))

    for record in records:
        old = previous.get(record["id"])
        reappeared = bool(old and old.get("removed_at"))
        record["first_seen"] = old["first_seen"] if old else known_since.get(record["id"], now)
        record["last_seen"] = now
        record["presence"] = "current"
        hidden = record.get("suppressed_by", [])
        hidden_before = old["record"].get("suppressed_by", []) if old else []
        is_new = old is None or reappeared
        if (hidden and (is_new or hidden_before)) or (is_new and record["id"] in known_since):
            pass
        elif not baseline and is_new:
            changes["new"].append({"id": record["id"], "status": record["status"], "reappeared": reappeared})
        elif old and not reappeared:
            details = {
                f: {"before": old["record"][f], "after": record[f]} for f in TRACKED if old["record"][f] != record[f]
            }
            if bool(hidden) != bool(hidden_before):
                details["suppressed_by"] = {"before": hidden_before, "after": hidden}
            # Records from versions that did not collect services cannot be compared.
            if "exposed_services" in old["record"] and _services(old["record"]) != _services(record):
                details["exposed_services"] = {"before": _services(old["record"]), "after": _services(record)}
            before, after = _rule_ids(old["record"]), _rule_ids(record)
            if before != after:
                details["firewall_rules"] = {
                    "added": sorted(set(after) - set(before)),
                    "removed": sorted(set(before) - set(after)),
                }
            if details:
                changes["changed"].append({"id": record["id"], "details": details})
        current[record["id"]] = {"first_seen": record["first_seen"], "last_seen": now, "record": record}

    for asset_id, old in previous.items():
        if asset_id in current:
            continue
        if old.get("removed_at"):
            current[asset_id] = old
        elif asset_id in grouped:
            current[asset_id] = {**old, "removed_at": now}
        elif set(old["record"]["discovered_by"]) & incomplete_sources:
            record = {**old["record"], "presence": "stale"}
            stale.append(record)
            current[asset_id] = old
        else:
            current[asset_id] = {**old, "removed_at": now}
            if not old["record"].get("suppressed_by"):
                changes["removed"].append(
                    {"id": asset_id, "status": old["record"]["status"], "last_seen": old["last_seen"]}
                )
    return {"version": STATE_VERSION, "last_run": now, "assets": current}, changes, stale
