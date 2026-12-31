"""Command-line entry point."""

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

import urllib3

from . import __version__, pipeline, snapshot
from .config import ConfigError, load_config
from .report import html_report

EXIT_OK, EXIT_ERROR, EXIT_INCOMPLETE = 0, 2, 3


def build_parser():
    parser = argparse.ArgumentParser(
        prog="exposure-inventory",
        description="Builds an evidence-backed inventory of internet-facing systems from firewalls, DNS and Akamai.",
        epilog="Exit codes: 0 = complete, 2 = could not run, 3 = finished, but at least one source was incomplete.",
    )
    parser.add_argument("-c", "--config", default="config.yaml", help="configuration file (default: %(default)s)")
    parser.add_argument("--check-config", action="store_true", help="validate the configuration file and exit")
    parser.add_argument(
        "--no-verify-ssl",
        action="store_true",
        help="do not check the TLS certificates of Panorama and Akamai; insecure, as others could read the "
        "Panorama API key or alter the data",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="show progress")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr
    )
    # The EdgeGrid and HTTP libraries can log signed request details at lower levels.
    for name in ("akamai", "urllib3"):
        logging.getLogger(name).setLevel(logging.WARNING)
    try:
        config = load_config(args.config)
        if args.check_config:
            print("Configuration is valid.")
            return EXIT_OK
        if args.no_verify_ssl:
            config.disable_tls_verification()
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # Replaced by the one below.
            logging.warning(
                "TLS certificates are not checked, so the connections to Panorama and Akamai are not secure."
            )
        if not config.trusted:
            logging.warning(
                "No trusted or owned public ranges are configured, so no system can be marked as restricted."
            )
        if config.exclude_external_systems and not config.owned_public_ranges:
            logging.warning("No owned_public_ranges are configured, so systems of others cannot be told from yours.")
        return execute(config)
    except (ConfigError, snapshot.StateError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def execute(config, **overrides):
    started = datetime.now(timezone.utc)
    now = started.isoformat(timespec="seconds")
    output = Path(config.output.directory)
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    state_path = output / "state.json"
    state = snapshot.load(state_path)

    report = pipeline.run(config, now, **overrides)
    incomplete = pipeline.incomplete_sources(report)
    new_state, changes, stale = snapshot.apply(report["assets"], state, now, incomplete)
    pipeline.finish(report, changes, stale)

    stamp = started.strftime("%Y%m%dT%H%M%SZ")
    rendered = {
        kind: json.dumps(report, indent=2) if kind == "json" else html_report.render(report)
        for kind in config.output.formats
    }
    written = []
    for kind, content in rendered.items():
        for name in (f"inventory-{stamp}.{kind}", f"inventory-latest.{kind}"):
            snapshot.write_private(output / name, content)
        written.append(output / f"inventory-{stamp}.{kind}")
    # Saved last, so a failed run is not mistaken for the previous one.
    snapshot.save(state_path, new_state)

    summary = report["summary"]
    print(f"{summary['assets']} assets from {summary['matching_firewall_rules']} matching firewall rules")
    for status, count in summary["by_status"].items():
        print(f"  {status:20} {count}")
    if summary["suppressed_assets"] or summary["suppressed_firewall_rules"]:
        print(
            f"Suppressed: {summary['suppressed_assets']} assets, {summary['suppressed_firewall_rules']} firewall rules"
        )
    if not changes["baseline"]:
        print(
            f"Changes: {len(changes['new'])} new, {len(changes['changed'])} changed, {len(changes['removed'])} removed"
        )
    for name in sorted(incomplete):
        source = report["sources"][name]
        print(
            f"Incomplete: {source['label']} ({source['status']}){': ' + source['error'] if 'error' in source else ''}"
        )
    for path in written:
        print(f"Wrote {path}")
    failed = [n for n in incomplete if report["sources"][n]["status"] != "disabled"]
    return EXIT_INCOMPLETE if failed else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
