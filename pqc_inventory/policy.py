"""Evidence and algorithm classifications for migration triage."""

import re

DOMAINS = (
    "network_transport", "vpn_ipsec", "wireless", "application_crypto", "pki",
    "identity_credentials", "data_at_rest",
    "software_signing", "firmware_signing", "hardware_root_of_trust", "vendor_readiness",
)
USES = ("key_establishment", "signature", "symmetric", "hash")

TLS_GROUPS = (
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "MLKEM512", "MLKEM768", "MLKEM1024",
)
SSH_PQ = {
    "mlkem768x25519-sha256", "mlkem768x25519-sha256@openssh.com", "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}
CLASSICAL_SIGNATURE = re.compile(
    r"(?:rsa\d*|rsassapss|rsapss(?:(?:rsae|pss)?sha(?:256|384|512))?|rsapkcs1sha(?:1|256|384|512)"
    r"|rsasha2(?:256|512)|sha(?:1|224|256|384|512)(?:withrsa(?:encryption)?|rsa)"
    r"|ecdsa(?:withsha(?:1|224|256|384|512)|secp\d+r1sha(?:256|384|512)"
    r"|brainpoolp\d+r1sha(?:256|384|512)|sha2nistp(?:256|384|521))?"
    r"|eddsa|ed25519|ed448|dsa(?:withsha(?:1|224|256))?|idecpublickey|ec"
    r"|ssh(?:rsa|dss|ed25519)|sksshed25519|skecdsasha2nistp256|(?:rs|ps|es)(?:256|384|512))"
)
CONTROLLED_STATEFUL_SIGNATURE_DOMAINS = {
    "software_signing", "firmware_signing", "hardware_root_of_trust",
}


def normalize(name):
    return re.sub(r"[^a-z0-9]", "", name.casefold())


TLS_PQ = {normalize(group) for group in TLS_GROUPS}


def assess_algorithm(profile, domain, use, name):
    """Classify the particular use of an observed or verified algorithm."""
    key = normalize(name)
    if use in {"key_establishment", "signature"} and (
        key.startswith(("pairingbased", "bls12")) or key in {"bls", "bn254", "bn256"}
    ):
        return "migration_needed", "Pairing-based public-key cryptography was observed."
    if use == "key_establishment":
        if key in {"mlkem1024", "mlkem1024sha384", "mlkem1024sha384opensshcom"}:
            return "pqc_observed", "ML-KEM-1024 was observed for key establishment."
        if key in TLS_PQ or name.lower() in SSH_PQ:
            if profile == "cnsa2":
                return "review_required", "Review this construction against the applicable CNSA 2.0 protocol profile."
            return "pqc_observed", "A post-quantum key establishment algorithm or hybrid was observed."
        if re.fullmatch(r"(?:x25519|x448|p(?:256|384|521)|(?:prime|secp)\d+[rv]1|brainpoolp\d+r1(?:tls\d+)?|ffdhe\d+|(?:ff|ec)?dh(?:e)?\d*|(?:ec|ff)?mqv|ecdhsha2\w+|diffiehellman\w+|curve(?:25519|448)sha\w+|rsa(?:oaep|esoaep|keytransport)?\d*|(?:ike|ikev2|dh)group2[234])", key):
            return "migration_needed", "Classical public-key establishment was observed."
    if use == "signature":
        if key == "sshmldsa87":
            key = "mldsa87"
        if key in {"mldsa44", "mldsa65", "mldsa87"}:
            if profile == "cnsa2" and key != "mldsa87":
                return "migration_needed", "Review migration to ML-DSA-87 for this CNSA 2.0 use."
            return "pqc_observed", "ML-DSA was observed for signing or authentication."
        if key.startswith("slhdsa"):
            if profile == "cnsa2":
                return "review_required", "Review the signing algorithm against CNSA 2.0."
            return "pqc_observed", "An SLH-DSA signing algorithm was observed."
        if key in {"lms", "hsslms", "xmss", "xmssmt"}:
            if profile == "enterprise" or domain in CONTROLLED_STATEFUL_SIGNATURE_DOMAINS:
                return "pqc_observed", "A stateful hash-based signature was observed. Verify parameters and key-state management."
            return "review_required", "Verify that this use falls within the CNSA 2.0 software or firmware signing allowances."
        ssh_aware = normalize(name.lower().removesuffix("-cert-v01@openssh.com").removesuffix("@openssh.com"))
        if CLASSICAL_SIGNATURE.fullmatch(ssh_aware):
            return "migration_needed", "Classical signing or authentication was observed."
    if use == "symmetric":
        if profile == "cnsa2" and re.match(r"(?:aes(?:128|192)|(?:tls)?chacha20|(?:3|triple)des)", key.removeprefix("tls")):
            return "review_required", "Review the symmetric algorithm against the applicable CNSA 2.0 profile."
        return "recorded", "Symmetric algorithm recorded for profile review."
    if use == "hash":
        allowed = {"sha384", "sha512"}
        if domain == "hardware_root_of_trust":
            allowed.update(("sha3384", "sha3512"))
        if profile == "cnsa2" and key not in allowed:
            return "review_required", "Verify the hash and its use against the applicable CNSA 2.0 profile."
        return "recorded", "Hash algorithm recorded for profile review."
    return "unknown", "Review this algorithm identifier and its cryptographic use."


def finding(asset, domain, use, method, location, algorithm="", status=None, note="", **details):
    if status is None:
        status, note = assess_algorithm(asset["profile"], domain, use, algorithm)
    return {
        "asset_id": asset["id"], "domain": domain, "use": use, "method": method,
        "location": location, "algorithm": algorithm, "status": status, "note": note,
        "details": details,
    }


def priority(asset, findings):
    pending = any(item["status"] in {"migration_needed", "review_required", "unknown"} for item in findings)
    if not pending:
        return "monitor"
    if asset["firmware_root"] == "fixed":
        return "high"
    if asset["criticality"] == "critical" or asset["data_lifetime"] == "long_lived":
        return "high"
    if asset["exposure"] == "external" or asset["criticality"] == "high" or asset["dependency_reach"] == "shared":
        return "high"
    context = ("criticality", "data_lifetime", "exposure", "firmware_root", "dependency_reach")
    if any(asset[field] == "unknown" for field in context):
        return "needs_context"
    return "standard"
