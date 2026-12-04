"""Synthetic workbench data. Demo mode performs no network operations."""

import json
from collections import Counter

from . import __version__
from .__main__ import POLICY_VERSION, publish, summarize_coverage
from .network import label, tls_findings
from .policy import priority
from .scope import load_scope

INITIAL_SCAN = "demo-001"
INITIAL_TIME = "2026-12-04T15:20:00+00:00"
SYNTHETIC = (
    ("Archive Console", "198.51.100.24", "archive.example.test", 443, "TLSv1.2", "secp256r1", 10),
    ("Object Store", "198.51.100.35", "storage.example.test", 443, "TLSv1.3", "X25519", 0),
    ("Application Proxy", "203.0.113.16", "proxy.example.test", 443, "TLSv1.3", "X25519MLKEM768", 0),
    ("Build Service", "192.0.2.18", "build.example.test", 8443, "TLSv1.3", "X25519MLKEM768", 21),
)
TASKS = (
    ("demo-archive", "Renew the archive console certificate", "Archive Console", "urgent", "open",
     "The simulated management endpoint returns an expired RSA-2048 certificate and negotiates TLS 1.2."),
    ("demo-storage", "Enable hybrid key exchange", "Object Store", "high", "in_progress",
     "The simulated TLS 1.3 endpoint selects standalone X25519."),
    ("demo-proxy", "Plan authentication migration", "Application Proxy", "high", "open",
     "Hybrid key exchange succeeded. The simulated service still authenticates with RSA."),
    ("demo-build", "Verify the internal issuing CA", "Build Service", "planned", "open",
     "The simulated client could not verify the certificate chain."),
)


def scope():
    return {"schema_version": 1, "assets": [
        {"id": asset, "owner": "Demo team", "profile": "enterprise", "criticality": "high",
         "exposure": "internal", "endpoints": [
             {"protocol": "https", "host": ip, "port": port, "server_name": host},
         ]}
        for asset, ip, host, port, _, _, _ in SYNTHETIC
    ]}


def prepare(directory):
    assets = directory / "scope.json"
    if not assets.exists():
        assets.write_text(json.dumps(scope(), indent=2) + "\n", encoding="utf-8")
    seed = directory / "initial-tasks.json"
    if not seed.exists():
        rows = (dict(zip(("id", "title", "asset", "priority", "status", "notes"), row),
                     advisory="nsa-2026") for row in TASKS)
        seed.write_text(json.dumps(list(rows), indent=2) + "\n", encoding="utf-8")
    runs = directory / "runs"
    runs.mkdir(mode=0o700, exist_ok=True)
    first = runs / INITIAL_SCAN
    if not first.exists():
        write_report(first, INITIAL_TIME)


def write_report(path, collected):
    assets = []
    counts = Counter()
    for asset, (_, ip, _, _, protocol, group, verify) in zip(load_scope(path.parent.parent / "scope.json"), SYNTHETIC):
        target = asset["endpoints"][0]
        modern = protocol == "TLSv1.3"
        pqc = "MLKEM" in group
        default = {
            "outcome": "negotiated", "protocol": protocol, "group": group,
            "cipher": "TLS_AES_256_GCM_SHA384" if modern else "ECDHE-RSA-AES256-GCM-SHA384",
            "signature": "rsa_pss_rsae_sha256" if modern else "rsa_pkcs1_sha256",
            "verification_code": verify, "certificates_sent": 1,
            "certificates": [{"index": 0, "key": "RSA", "bits": 2048, "curve": "",
                              "signature": "sha256WithRSAEncryption"}],
        }
        probes = {"default": default, "X25519MLKEM768": default if pqc else {"outcome": "tls_alert"}}
        findings = tls_findings(asset, label(target, ip), default, "default")
        counts.update(row["status"] for row in findings)
        asset.update(
            priority=priority(asset, findings),
            coverage=summarize_coverage(findings), findings=findings, source_scans=[],
            endpoints=[{"target": target, "addresses": [{"address": ip, "probes": probes}], "resolved_count": 1}],
        )
        assets.append(asset)
    publish(path, {
        "schema_version": 1, "scanner_version": __version__, "policy_version": POLICY_VERSION,
        "collected_at_utc": collected, "network_enabled": False, "simulated": True,
        "openssl_version": None, "tls_probe_groups": ["X25519MLKEM768"],
        "summary": {"assets": len(assets), "scoped_endpoints": len(assets), "findings_by_status": dict(counts)},
        "assets": assets,
    })
