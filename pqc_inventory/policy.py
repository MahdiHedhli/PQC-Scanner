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
    r"|ssh(?:rsa|dss|ed25519)|sksshed25519|skecdsasha2nistp256|(?:rs|ps|es)(?:256|384|512)"
    r"|p(?:192|224|256|384|521)|(?:prime|secp)(?:192|224|256|384|521)[rv]1|nistp(?:256|384|521)"
    r"|brainpoolp\d+r1|sect\d+[kr]1|x25519|x448|curve(?:25519|448))"
)
CLASSICAL_KEY = re.compile(
    r"(?:x25519|x448|p(?:192|224|256|384|521)|(?:prime|secp)\d+[rv]1|nistp(?:256|384|521)"
    r"|brainpoolp\d+r1(?:tls\d+)?|sect\d+[kr]1|ffdhe\d+|(?:ff|ec)?dh(?:e)?\d*|(?:ec|ff)?mqv|ecdhsha2\w+"
    r"|diffiehellman\w+|curve(?:25519|448)(?:sha\w+)?|rsa(?:oaep|esoaep|keytransport)?\d*"
    r"|(?:ike|ikev2|dh)?group(?:1|2|5|14|15|16|17|18|22|23|24)|modp(?:768|1024|1536|2048)\w*"
    r"|dhmqv)"
)
CONTROLLED_STATEFUL_SIGNATURE_DOMAINS = {
    "software_signing", "firmware_signing", "hardware_root_of_trust",
}
PQC_TARGET = (
    "Replace key establishment with ML-KEM (FIPS 203) and signatures with ML-DSA (FIPS 204) "
    "or SLH-DSA (FIPS 205). Interim: algorithms that remain approved in NIST's revised guidelines. "
    "National security systems: CNSA 2.0, or CNSA 1.0 until 2.0 implementations are feasible."
)
IMMEDIATE_NOTE = (
    "Immediate mitigation is required: reconfigure to approved cryptography, apply compensating "
    "controls that remove adversary exposure, or add protection layers until full migration. "
    + PQC_TARGET
)
ACCELERATED_ECC_NOTE = (
    "NIST deprecated elliptic curves smaller than 384 bits, including P-256 and Ed25519, on "
    "December 30, 2026 and recommends migrating off them now. After December 31, 2027 those "
    "curves are disallowed except legacy use: verifying signatures and recomputing keys for "
    "information that is already protected. Transition quickly per the NSA CSA and NIST/CISA guidance. "
    + PQC_TARGET
)
LATER_CLASSICAL_NOTE = (
    "Classical public-key cryptography remains quantum-vulnerable. NIST plans to deprecate RSA "
    "and elliptic-curve cryptography on P-384 and larger curves after December 31, 2028, with "
    "quantum-vulnerable public-key algorithms planned to be generally disallowed after "
    "December 31, 2032. "
    + PQC_TARGET
)
NAMED_LARGER_CURVE = re.compile(
    r"(?:p(?:384|521)|(?:prime|secp)(?:384|521)[rv]1|nistp(?:384|521)|brainpoolp(?:384|512)r1|"
    r"sect(?:409|571)[kr]1|ed448|x448|curve448|sha2nistp(?:384|521)|secp(?:384|521)r1sha|"
    r"es(?:384|512)|ecdhsha2nistp(?:384|521)|skecdsasha2nistp384)"
)
NAMED_SMALLER_CURVE = re.compile(
    r"(?:p(?:192|224|256)|(?:prime|secp)(?:192|224|256)[rv]1|nistp256|brainpoolp(?:160|192|224|256|320)r1|"
    r"sect(?:163|233|283)[kr]1|ed25519|x25519|curve25519|sha2nistp256|secp256r1sha|es256|"
    r"ecdhsha2nistp256|skecdsasha2nistp256|sksshed25519)"
)
HASH_HINT_LARGER = re.compile(r"(?:withsha(?:384|512)|sha(?:384|512)withecdsa)")
HASH_HINT_SMALLER = re.compile(r"(?:withsha256|sha256withecdsa)")
NON_NIST_CURVE = re.compile(r"(?:brainpoolp\d+r1|sect\d+[kr]1)")
DEPRECATED_DH = re.compile(
    r"(?:group(?:22|23|24)|(?:ike(?:v2)?|dh)?group(?:1|2|5)(?!\d)|rfc5114|"
    r"diffiehellmangroup(?:1|2|5)sha|modp(?:768|1024|1536)(?:sha\w+)?|"
    r"ffdhe(?:512|768|1024|1536)|dh(?:e)?(?:768|1024|1536))"
)
DSA_NAME = re.compile(
    r"(?:dsa(?:withsha(?:1|224|256))?|sshdss|dss|sha(?:1|224|256)withdsa|cryptodsa)"
)


def normalize(name):
    return re.sub(r"[^a-z0-9]", "", name.casefold())


TLS_PQ = {normalize(group) for group in TLS_GROUPS}


def is_pairing(key):
    return key.startswith(("pairingbased", "bls12")) or key in {"bls", "bn254", "bn256"} or "pairing" in key


def is_dsa(key):
    if "mldsa" in key or "slhdsa" in key:
        return False
    return bool(DSA_NAME.fullmatch(key) or key == "dsa")


def is_deprecated_dh(key):
    return bool(DEPRECATED_DH.search(key))


def ssh_aware(name):
    return name.lower().removesuffix("-cert-v01@openssh.com").removesuffix("@openssh.com")


def is_larger_curve(key):
    return bool(NAMED_LARGER_CURVE.search(key))


def is_accelerated_ecc(key):
    if NAMED_LARGER_CURVE.search(key):
        return False
    if NAMED_SMALLER_CURVE.search(key):
        return True
    if HASH_HINT_LARGER.search(key):
        return False
    if HASH_HINT_SMALLER.search(key):
        return True
    return key in {
        "eddsa", "ecdsa", "ecdh", "ec", "idecpublickey", "ecdhe", "ecc",
        "ellipticcurve", "primefieldec",
    }


def unrecognized_pqc_composite(key):
    return any(token in key for token in ("mlkem", "mldsa", "slhdsa")) and key not in TLS_PQ


def algorithm_urgency(use, name):
    """Return immediate, accelerated, or empty for a public-key observation."""
    key = normalize(ssh_aware(name) if name else "")
    if not key or unrecognized_pqc_composite(key):
        return ""
    if is_pairing(key) or is_dsa(key) or is_deprecated_dh(key):
        return "immediate"
    if is_accelerated_ecc(key):
        return "accelerated"
    return ""


def curve_note(name):
    key = normalize(ssh_aware(name) if name else "")
    if "brainpool" in key:
        return (
            " Brainpool curves are not NIST SP 800-186 approved curves; NIST assigns non-approved "
            "curves the transition status for their security strength."
        )
    if NON_NIST_CURVE.search(key):
        return " This named curve is classified by field size against the NIST transition schedule."
    return ""


def public_key_note(use, name, fallback):
    urgency = algorithm_urgency(use, name)
    extra = curve_note(name)
    if urgency == "immediate":
        key = normalize(ssh_aware(name) if name else "")
        if is_dsa(key):
            lead = "DSA was observed. NIST currently disallows DSA signing; verification is legacy use only. "
        elif is_deprecated_dh(key):
            lead = (
                "A deprecated Diffie-Hellman group was observed, such as IKE groups 22, 23, or 24 "
                "or a modulus below 2048 bits. NIST currently disallows finite-field DH with "
                "FIPS 186-type parameters and with primes below 2048 bits. "
            )
        else:
            lead = "Pairing-based public-key cryptography was observed. "
        return "migration_needed", lead + IMMEDIATE_NOTE
    if urgency == "accelerated":
        return "migration_needed", (
            "Elliptic-curve cryptography smaller than 384 bits, or a curve other than P-384 or P-521, "
            "was observed. " + ACCELERATED_ECC_NOTE + extra
        )
    return "migration_needed", fallback + " " + LATER_CLASSICAL_NOTE + extra


def assess_algorithm(profile, domain, use, name):
    """Classify the particular use of an observed or verified algorithm."""
    key = normalize(name)
    if is_pairing(key) and use in {"", "key_establishment", "signature"}:
        return public_key_note(use or "signature", name, "")
    if is_dsa(key) and use in {"", "signature"}:
        return public_key_note("signature", name, "")
    if use == "key_establishment":
        if key in {"mlkem1024", "mlkem1024sha384", "mlkem1024sha384opensshcom"}:
            return "pqc_observed", "ML-KEM-1024 was observed for key establishment."
        if key == "mlkem" or key in TLS_PQ or name.lower() in SSH_PQ:
            if profile == "cnsa2":
                return "review_required", "Review this construction against the applicable CNSA 2.0 protocol profile."
            return "pqc_observed", "A post-quantum key establishment algorithm or hybrid was observed."
        if unrecognized_pqc_composite(key):
            return "unknown", "Review this algorithm identifier and its cryptographic use."
        if is_deprecated_dh(key) or is_accelerated_ecc(key) or CLASSICAL_KEY.fullmatch(key):
            fallback = "Classical public-key establishment was observed."
            return public_key_note(use, name, fallback)
    if use == "signature":
        if key == "sshmldsa87":
            key = "mldsa87"
        if key == "mldsa" or key in {"mldsa44", "mldsa65", "mldsa87"}:
            if profile == "cnsa2" and key not in {"mldsa", "mldsa87"}:
                return "migration_needed", "Review migration to ML-DSA-87 for this CNSA 2.0 use."
            if profile == "cnsa2" and key == "mldsa":
                return "review_required", "Review the signing algorithm against CNSA 2.0."
            return "pqc_observed", "ML-DSA was observed for signing or authentication."
        if key.startswith("slhdsa"):
            if profile == "cnsa2":
                return "review_required", "Review the signing algorithm against CNSA 2.0."
            return "pqc_observed", "An SLH-DSA signing algorithm was observed."
        if key in {"lms", "hsslms", "xmss", "xmssmt"}:
            if profile == "enterprise" or domain in CONTROLLED_STATEFUL_SIGNATURE_DOMAINS:
                return "pqc_observed", "A stateful hash-based signature was observed. Verify parameters and key-state management."
            return "review_required", "Verify that this use falls within the CNSA 2.0 software or firmware signing allowances."
        ssh_key = normalize(ssh_aware(name))
        if unrecognized_pqc_composite(ssh_key):
            return "unknown", "Review this algorithm identifier and its cryptographic use."
        if (
            is_dsa(ssh_key) or is_accelerated_ecc(ssh_key) or is_larger_curve(ssh_key)
            or CLASSICAL_SIGNATURE.fullmatch(ssh_key) or ssh_key.startswith("ecdsa")
        ):
            fallback = "Classical signing or authentication was observed."
            return public_key_note(use, name, fallback)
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
    if any(
        item["status"] in {"migration_needed", "review_required"}
        and algorithm_urgency(item["use"], item["algorithm"]) == "immediate"
        for item in findings
    ):
        return "high"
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
