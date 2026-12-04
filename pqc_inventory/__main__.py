"""Command-line entry point for collecting and exporting the inventory."""

import argparse
import csv
import json
import math
import os
import shutil
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .network import openssl_capabilities, scan_endpoint
from .policy import DOMAINS, finding, priority
from .scope import PRODUCT_FIELDS, load_scope
from .source import scan_source

POLICY_VERSION = "2026-12-04"
CSV_FIELDS = ("asset_id", "owner", *PRODUCT_FIELDS, "profile", "priority", "domain", "use", "method",
              "location", "algorithm", "status", "note", "details")


def imported(asset, item):
    state = item["state"]
    options = {
        "vendor_reported": ("review_required", "Verify vendor readiness for the deployed version and use."),
        "review_required": ("review_required", "Review the supplied evidence."),
        "not_applicable": ("not_applicable", "The inventory owner marked this domain out of scope."),
    }
    status, note = options.get(state, (None, ""))
    return finding(
        asset, item["domain"], item["use"], "imported", item["reference"], item["algorithm"],
        status=status, note=note, evidence_state=state, notes=item["notes"],
    )


def summarize_coverage(findings, incomplete=()):
    coverage = {}
    for domain in DOMAINS:
        rows = [item for item in findings if item["domain"] == domain]
        methods = {item["method"] for item in rows}
        if rows and all(item["status"] == "not_applicable" for item in rows):
            coverage[domain] = "not_applicable"
        elif any(item["status"] not in {"unknown", "not_applicable"} for item in rows
                 if item["method"] in {"negotiated", "presented_certificate", "advertised"}
                 or item["details"].get("evidence_state") == "verified"):
            coverage[domain] = "partial" if domain in incomplete else "observed"
        elif methods & {"source_match", "imported"}:
            coverage[domain] = "review_pending"
        else:
            coverage[domain] = "unassessed"
    return coverage


def gather_asset(asset, live, executable, groups, timeout, ca_file, source_base):
    observations = []
    source_runs = []
    findings = [imported(asset, item) for item in asset["evidence"]]
    for endpoint in asset["endpoints"]:
        if live:
            observation, rows = scan_endpoint(asset, endpoint, executable, groups, timeout, ca_file)
            observations.append(observation)
            findings.extend(rows)
        else:
            observations.append({"target": endpoint, "addresses": [], "resolution": "not_run"})
    for root in asset["source_roots"]:
        summary, rows = scan_source(asset, root, source_base)
        source_runs.append(summary)
        findings.extend(rows)
    incomplete = set()
    for observation in observations:
        addresses = observation.get("addresses", [])
        if len(addresses) != observation.get("resolved_count", 0) or not addresses or any(
            (address["probes"].get("default") or address["probes"].get("advertisement", {})).get("outcome")
            not in {"negotiated", "advertised"}
            for address in addresses
        ):
            incomplete.add("network_transport")
            if observation["target"]["protocol"] != "ssh":
                incomplete.add("pki")
    if any(row["use"] == "certificate_verification" for row in findings):
        incomplete.add("pki")
    for summary in source_runs:
        if summary["truncated"] or summary["unreadable"] or summary["unscanned_files"]:
            incomplete.add("application_crypto")
            findings.append(finding(asset, "application_crypto", "", "coverage", summary["root"], status="unknown",
                                    note="Source collection was incomplete. Review the recorded limits and unreadable entries."))
    coverage = summarize_coverage(findings, incomplete)
    for domain, state in coverage.items():
        if state == "unassessed":
            findings.append(finding(asset, domain, "", "coverage", asset["id"], status="unknown",
                                    note="No conclusive evidence for this domain in the collected inventory."))
    attributes = {key: value for key, value in asset.items() if key not in {"endpoints", "source_roots", "evidence"}}
    return {
        **attributes, "priority": priority(asset, findings), "coverage": coverage,
        "endpoints": observations, "source_scans": source_runs, "findings": findings,
    }


def csv_value(value):
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n"))):
        return "'" + value
    return value


def write_csv(file, assets):
    writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for asset in assets:
        for finding_row in asset["findings"]:
            row = {key: value for key, value in finding_row.items() if key != "details"}
            row.update({key: asset[key] for key in ("owner", *PRODUCT_FIELDS, "profile", "priority")})
            row["details"] = json.dumps(finding_row["details"], ensure_ascii=True, sort_keys=True)
            writer.writerow({key: csv_value(value) for key, value in row.items()})


def publish(output, report):
    # Reserve the output path and publish the JSON last as the completion marker.
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=output) as staging:
        json_path = Path(staging) / "inventory.json"
        csv_path = Path(staging) / "findings.csv"
        with open(json_path, "w", encoding="utf-8", opener=private_open) as file:
            json.dump(report, file, ensure_ascii=True, indent=2)
            file.write("\n")
        with open(csv_path, "w", encoding="utf-8", newline="", opener=private_open) as file:
            write_csv(file, report["assets"])
        os.replace(csv_path, output / csv_path.name)
        os.replace(json_path, output / json_path.name)


def private_open(path, flags):
    return os.open(path, flags, 0o600)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", type=Path, help="JSON asset scope")
    parser.add_argument("--out", required=True, type=Path, help="new directory for inventory.json and findings.csv")
    parser.add_argument("--network", action="store_true", help="probe only the configured endpoints on the network")
    parser.add_argument("--openssl", default="openssl", help="trusted OpenSSL 3.5+ executable")
    parser.add_argument("--ca-file", type=Path, help="PEM CA bundle for TLS certificate verification")
    parser.add_argument("--source-base", type=Path, help="approved directory containing all source roots")
    parser.add_argument("--timeout", type=float, default=5, help="seconds per connection or OpenSSL operation (default: 5)")
    parser.add_argument("--workers", type=int, default=4, help="concurrent assets (default: 4, maximum: 16)")
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or not 0.1 <= args.timeout <= 60:
        parser.error("--timeout must be finite and within 0.1 to 60 seconds")
    if not 1 <= args.workers <= 16:
        parser.error("--workers must be between 1 and 16")
    try:
        source_base = Path(os.path.abspath(args.source_base or args.scope.absolute().parent))
        assets = load_scope(args.scope, source_base)
        if args.out.exists() or args.out.is_symlink():
            raise ValueError("Output directory already exists. Choose a new --out path.")
        if not args.out.parent.is_dir():
            raise ValueError("Output directory parent does not exist.")
        executable = version = None
        groups = []
        ca_file = str(args.ca_file.resolve(strict=True)) if args.ca_file else None
        if args.network and any(endpoint["protocol"] != "ssh" for asset in assets for endpoint in asset["endpoints"]):
            selected = shutil.which(args.openssl)
            if not selected:
                raise ValueError("OpenSSL executable not found. Provide --openssl for live TLS checks.")
            executable = os.path.abspath(selected)
            version, groups = openssl_capabilities(executable, args.timeout)
        if ca_file and not Path(ca_file).is_file():
            raise ValueError("--ca-file must be a regular file.")
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = [pool.submit(gather_asset, asset, args.network, executable, groups, args.timeout, ca_file, source_base)
                       for asset in assets]
            results = [job.result() for job in futures]
        counts = Counter(row["status"] for asset in results for row in asset["findings"])
        report = {
            "schema_version": 1, "scanner_version": __version__, "policy_version": POLICY_VERSION,
            "collected_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "network_enabled": args.network, "openssl_version": version, "tls_probe_groups": groups,
            "summary": {"assets": len(results), "scoped_endpoints": sum(len(asset["endpoints"]) for asset in results),
                        "findings_by_status": dict(sorted(counts.items()))},
            "assets": results,
        }
        publish(args.out, report)
        print(f"Inventoried {len(results)} assets and {report['summary']['scoped_endpoints']} scoped endpoints.")
        print(f"Reports: {str(args.out.absolute())!r}")
    except (OSError, ValueError) as error:
        print(f"Inventory failed: {str(error)!r}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
