"""Parse and validate the scope before collecting any evidence."""

import ipaddress
import json
import os
import re
import socket
from pathlib import Path

from .policy import DOMAINS, USES

PROTOCOLS = {
    "tls": 443, "https": 443, "ssh": 22, "smtp-starttls": 25,
    "imap-starttls": 143, "ldap-starttls": 389, "postgres-starttls": 5432,
}
CONTEXT = {
    "profile": ("enterprise", "cnsa2"),
    "criticality": ("unknown", "standard", "high", "critical"),
    "exposure": ("unknown", "internal", "external"),
    "data_lifetime": ("unknown", "short_lived", "long_lived"),
    "firmware_root": ("unknown", "updatable", "fixed", "not_applicable"),
    "dependency_reach": ("unknown", "limited", "shared"),
}
PRODUCT_FIELDS = ("make", "model", "patch_level")
EVIDENCE_STATES = ("verified", "vendor_reported", "review_required", "not_applicable")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I | re.ASCII)


def object_fields(value, required, allowed, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    if required - value.keys():
        raise ValueError(f"{label} is missing {', '.join(sorted(required - value.keys()))}")
    if value.keys() - allowed:
        raise ValueError(f"{label} has unknown fields: {', '.join(sorted(value.keys() - allowed))}")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key!r}")
        result[key] = value
    return result


def string(value, label, limit=256):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or not value.isprintable():
        raise ValueError(f"{label} must be a printable nonempty string of up to {limit} characters")
    return value


def choice(value, choices, label):
    if value not in choices:
        raise ValueError(f"{label} must be one of {', '.join(choices)}")
    return value


def entries(value, label):
    if not isinstance(value, list):
        raise ValueError(f"{label} must be an array")
    return value


def host_name(value, label, dns_only=False):
    name = string(value, label, 254).lower().removesuffix(".")
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        if len(name) > 253 or not all(DNS_LABEL.fullmatch(part) for part in name.split(".")):
            raise ValueError(f"{label} must be an IP address or ASCII DNS name") from None
        try:
            socket.inet_aton(name)
        except OSError:
            return name
        raise ValueError(f"{label} must use canonical dotted decimal for IPv4") from None
    if dns_only or "%" in name or address.is_unspecified or address.is_multicast:
        raise ValueError(f"{label} contains an unsupported address")
    return str(address)


def parse_endpoint(raw):
    fields = {"host", "protocol", "port", "server_name"}
    object_fields(raw, {"host"}, fields, "endpoint")
    protocol = choice(raw.get("protocol", "tls"), tuple(PROTOCOLS), "protocol")
    port = raw.get("port", PROTOCOLS[protocol])
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be an integer between 1 and 65535")
    host = host_name(raw["host"], "host")
    name = ""
    if "server_name" in raw:
        if protocol == "ssh":
            raise ValueError("SSH endpoints do not use TLS server_name")
        name = host_name(raw["server_name"], "server_name", dns_only=True)
    elif protocol != "ssh":
        try:
            ipaddress.ip_address(host)
        except ValueError:
            name = host
    return {"host": host, "protocol": protocol, "port": port, "server_name": name}


def host_probes(raw):
    fields = {"host", "protocols"}
    object_fields(raw, fields, fields, "host discovery entry")
    protocols = entries(raw["protocols"], "host discovery protocols")
    if not protocols:
        raise ValueError("Host discovery requires at least one protocol")
    return [parse_endpoint({"host": raw["host"], "protocol": protocol}) for protocol in protocols]


def parse_evidence(raw):
    fields = {"domain", "use", "algorithm", "state", "reference", "notes"}
    object_fields(raw, {"domain", "state", "reference"}, fields, "evidence")
    state = choice(raw["state"], EVIDENCE_STATES, "evidence state")
    if ("use" in raw) != ("algorithm" in raw) or (state == "verified" and "algorithm" not in raw):
        raise ValueError("Algorithm and use must appear together and are required for verified evidence")
    if state == "not_applicable" and "algorithm" in raw:
        raise ValueError("Evidence marked not_applicable cannot contain an algorithm")
    return {
        "domain": choice(raw["domain"], DOMAINS, "evidence domain"),
        "state": state,
        "reference": string(raw["reference"], "evidence reference", 1024),
        "use": choice(raw["use"], USES, "evidence use") if "use" in raw else "",
        "algorithm": string(raw["algorithm"], "evidence algorithm") if "algorithm" in raw else "",
        "notes": string(raw["notes"], "evidence notes", 1024) if "notes" in raw else "",
    }


def parse_asset(raw, scope_dir, source_base):
    fields = {"id", "owner", "endpoints", "hosts", "source_roots", "evidence", *CONTEXT, *PRODUCT_FIELDS}
    object_fields(raw, {"id"}, fields, "asset")
    asset_id = string(raw["id"], "asset id", 128)
    asset = {"id": asset_id, "owner": string(raw["owner"], "asset owner") if "owner" in raw else ""}
    for key in PRODUCT_FIELDS:
        asset[key] = string(raw[key], key) if key in raw else ""
    for key, choices in CONTEXT.items():
        asset[key] = choice(raw.get(key, choices[0]), choices, key)
    asset["endpoints"] = [parse_endpoint(item) for item in entries(raw.get("endpoints", []), "endpoints")]
    for item in entries(raw.get("hosts", []), "hosts"):
        asset["endpoints"].extend(host_probes(item))
    if len({tuple(endpoint.values()) for endpoint in asset["endpoints"]}) != len(asset["endpoints"]):
        raise ValueError(f"{asset_id} has duplicate endpoints")
    asset["source_roots"] = []
    for item in entries(raw.get("source_roots", []), "source_roots"):
        root = scope_dir / string(item, "source root", 1024)
        validate_source_path(root, source_base)
        asset["source_roots"].append(root)
    asset["evidence"] = [parse_evidence(item) for item in entries(raw.get("evidence", []), "evidence")]
    na_domains = {item["domain"] for item in asset["evidence"] if item["state"] == "not_applicable"}
    collected = {item["domain"] for item in asset["evidence"] if item["state"] != "not_applicable"}
    if asset["endpoints"]:
        collected.add("network_transport")
    if any(endpoint["protocol"] != "ssh" for endpoint in asset["endpoints"]):
        collected.add("pki")
    if asset["source_roots"]:
        collected.add("application_crypto")
    if na_domains & collected:
        raise ValueError(f"{asset_id} has evidence or collection scope for a domain marked not_applicable")
    return asset


def validate_source_path(root, base):
    if ".." in root.parts or not root.is_relative_to(base):
        raise ValueError("A source root is outside the approved directory or uses parent traversal. Check --source-base.")
    try:
        resolved = root.resolve()
    except (OSError, RuntimeError) as error:
        raise ValueError("Unable to resolve a source root.") from error
    if not resolved.is_relative_to(base.resolve()):
        raise ValueError("A source root is outside the approved source directory. Check --source-base.")
    return root


def load_scope(path, source_base=None):
    path = Path(path).absolute()
    source_base = Path(os.path.abspath(source_base or path.parent))
    if not source_base.is_dir():
        raise ValueError("The approved source directory must exist.")
    with path.open(encoding="utf-8") as file:
        raw = json.load(file, object_pairs_hook=unique_object)
    object_fields(raw, {"schema_version", "assets"}, {"schema_version", "assets"}, "scope")
    if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
        raise ValueError("scope schema_version must be 1")
    assets = [parse_asset(item, path.parent, source_base) for item in entries(raw["assets"], "assets")]
    if not assets or len({asset["id"] for asset in assets}) != len(assets):
        raise ValueError("scope must contain assets with unique IDs")
    return assets
