"""Perform bounded, unauthenticated protocol checks against scoped TCP services."""

import ipaddress
import os
import re
import selectors
import socket
import struct
import subprocess
import time

from .policy import TLS_GROUPS, TLS_PQ, assess_algorithm, finding, normalize

MAX_TLS_OUTPUT = 256 * 1024
MAX_ADDRESSES = 32
CNSA_PROBE = "cnsa2_tls_draft"
CNSA_CIPHER = "TLS_AES_256_GCM_SHA384"
SAFE_TOKEN = r"[A-Za-z0-9_.@+/-]{1,128}"
TLS_VERSION = r"TLSv1(?:\.[0-3])?"
CIPHER_LINE = r"^New, (?:SSLv3|" + TLS_VERSION + r"), Cipher is (" + SAFE_TOKEN + r")[ \t]*$"
STATIC_RSA_CIPHER = re.compile(
    r"(?:AES(?:128|256)|CAMELLIA(?:128|256)|ARIA(?:128|256)|SEED|DES-CBC3|RC4|IDEA)"
    r"(?:-(?:GCM|CCM8?|CBC))?(?:-SHA(?:1|256|384)?|-MD5)?"
)
CERTIFICATE_LINE = (
    r"^ *(\d{1,3}) s:[^\n]*\n   i:[^\n]*\n   a:PKEY: *(" + SAFE_TOKEN + r")"
    r"(?:, (?:(\d{1,5}) \(bit\)|\((" + SAFE_TOKEN + r")\)))?; sigalg: *("
    + SAFE_TOKEN + r")[ \t]*$"
)


def openssl_call(executable, arguments, timeout):
    """Bound time and output even when a peer or proxy misbehaves."""
    with subprocess.Popen(
        [executable, *arguments], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, env={"LC_ALL": "C"},
    ) as process, selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        output = bytearray()
        try:
            while selector.select(max(0, deadline - time.monotonic())):
                chunk = os.read(process.stdout.fileno(), 16384)
                if not chunk:
                    code = process.wait(timeout=max(0, deadline - time.monotonic()))
                    return code, output.decode("utf-8", "replace")
                output.extend(chunk)
                if len(output) > MAX_TLS_OUTPUT:
                    return None, "output_limit"
                if time.monotonic() >= deadline:
                    break
        except subprocess.TimeoutExpired:
            pass
        finally:
            if process.poll() is None:
                process.kill()
        return None, "timeout"


def openssl_capabilities(executable, timeout):
    code, version = openssl_call(executable, ["version"], timeout)
    if code != 0 or not re.match(r"OpenSSL (?:3\.(?:[5-9]|[1-9]\d+)|[4-9]\.\d+|[1-9]\d+\.\d+)\.", version):
        raise ValueError("Live TLS checks require OpenSSL 3.5 or later. Set --openssl to a trusted executable.")
    code, groups = openssl_call(executable, ["list", "-tls1_3", "-tls-groups"], timeout)
    if code != 0:
        raise ValueError("OpenSSL could not list local TLS 1.3 group support")
    available = {name.casefold() for name in re.split(r"[:\s]+", groups)}
    return version.splitlines()[0], [group for group in TLS_GROUPS if group.casefold() in available]


def resolve(endpoint):
    candidates = socket.getaddrinfo(
        endpoint["host"], endpoint["port"], type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
    )
    addresses = []
    for family, _, _, _, sockaddr in candidates:
        ip = ipaddress.ip_address(sockaddr[0])
        routed = getattr(ip, "ipv4_mapped", None) or ip
        if routed.is_multicast or routed.is_unspecified:
            continue
        if family == socket.AF_INET6 and sockaddr[3]:
            continue
        if (family, sockaddr) not in addresses:
            addresses.append((family, sockaddr))
    if not addresses:
        raise ValueError("no_usable_address")
    return sorted(addresses, key=lambda entry: ipaddress.ip_address(entry[1][0]).packed)


def label(endpoint, address=None):
    host = endpoint["host"]
    name = f" [{endpoint['server_name']}]" if endpoint["server_name"] and endpoint["server_name"] != host else ""
    host = f"[{host}]" if ":" in host else host
    route = f" via {address}" if address else ""
    return f"{endpoint['protocol']}://{host}:{endpoint['port']}{name}{route}"


def tls_arguments(endpoint, address, ca_file):
    port = endpoint["port"]
    peer = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
    args = ["s_client", "-connect", peer, "-showcerts", "-no_ign_eof", "-nocommands",
            "-no-interactive", "-nameopt", "RFC2253", "-no_ticket"]
    if endpoint["server_name"]:
        name = endpoint["server_name"]
        args += ["-servername", name, "-verify_hostname", name]
    else:
        args += ["-noservername", "-verify_ip", endpoint["host"]]
    if ca_file:
        args += ["-CAfile", ca_file]
    protocol = endpoint["protocol"]
    if protocol.endswith("-starttls"):
        args += ["-starttls", protocol.removesuffix("-starttls")]
        if protocol == "smtp-starttls":
            args += ["-name", "pqc-inventory.invalid"]
    if protocol == "https":
        args += ["-alpn", "h2,http/1.1"]
    return args


def token(data, pattern):
    match = re.search(pattern, data, re.MULTILINE)
    return match[1] if match else ""


def parse_tls(code, output):
    if code is None:
        return {"outcome": output}
    verification = re.search(r"^[ \t]*Verify return code: (\d{1,3}) \(", output, re.MULTILINE)
    summary = output[:verification.start()] if verification else ""
    cipher = token(summary, CIPHER_LINE)
    version = token(summary, r"^Protocol: (" + TLS_VERSION + r")[ \t]*$")
    if code != 0 or not version or cipher in {"", "NONE", "0000"} or not verification:
        error = output.lower()
        if "connection refused" in error:
            reason = "connection_refused"
        elif "unreachable" in error or "no route to host" in error:
            reason = "unreachable"
        elif "certificate required" in error:
            reason = "client_certificate_required"
        elif "alert " in error or "no shared cipher" in error:
            reason = "tls_alert"
        elif "wrong version number" in error or "unknown protocol" in error:
            reason = "unexpected_protocol"
        elif "not a valid command" in error or "unknown option" in error or "error setting" in error:
            reason = "local_client_error"
        else:
            reason = "handshake_inconclusive"
        return {"outcome": reason}
    group = ""
    if version == "TLSv1.3":
        group = token(summary, r"^Negotiated TLS1\.3 group: (" + SAFE_TOKEN + r")[ \t]*$")
    if not group:
        group = token(summary, r"^(?:Server|Peer) Temp Key: (?:ECDH, )?(" + SAFE_TOKEN + r")(?=[, \t]|$)")
    if version != "TLSv1.3" and normalize(group) in TLS_PQ:
        group = ""
    if not group and version != "TLSv1.3":
        if cipher.startswith(("ECDHE-", "DHE-")):
            group = cipher.split("-", 1)[0]
        elif STATIC_RSA_CIPHER.fullmatch(cipher):
            group = "RSA"
    chain_block = summary.partition("\nCertificate chain\n")[2].partition("\n---\n")[0]
    certificates = []
    for index, key, bits, curve, signature in re.findall(CERTIFICATE_LINE, chain_block, re.MULTILINE):
        certificates.append({"index": int(index), "key": key, "bits": int(bits) if bits else None,
                             "curve": curve, "signature": signature})
    return {
        "outcome": "negotiated", "protocol": version, "cipher": cipher, "group": group,
        "signature": token(summary, r"^Peer signature type: (" + SAFE_TOKEN + r")[ \t]*$"),
        "verification_code": int(verification[1]),
        "certificates": certificates, "certificates_sent": summary.count("\n-----BEGIN CERTIFICATE-----\n"),
        "alpn": token(summary, r"^ALPN protocol: (" + SAFE_TOKEN + r")[ \t]*$"),
    }


def cnsa_status(result):
    if result["outcome"] != "negotiated":
        return "review_required", "The constrained TLS probe did not demonstrate the draft CNSA 2.0 algorithms."
    chain = result["certificates"]
    if (
        result["protocol"] == "TLSv1.3" and result["group"].upper() == "MLKEM1024"
        and result["cipher"] == CNSA_CIPHER and normalize(result["signature"]) == "mldsa87"
        and chain and result["certificates_sent"] == len(chain)
        and [cert["index"] for cert in chain] == list(range(len(chain)))
        and all(cert["key"].upper() in {"ML-DSA-87", "MLDSA87"} and cert["signature"].upper() in {"ML-DSA-87", "MLDSA87"} for cert in chain)
        and result["verification_code"] == 0
    ):
        return "pqc_observed", "Observed the draft TLS algorithm set and successful OpenSSL certificate verification for this probe."
    return "review_required", "Review certificate algorithms, trust, and the negotiated draft CNSA 2.0 TLS parameters."


def tls_findings(asset, location, result, probe):
    report = []
    if probe == CNSA_PROBE:
        status, note = cnsa_status(result)
        report.append(finding(asset, "network_transport", "tls_profile", "negotiated_probe",
                              location, status=status, note=note, probe=probe))
    if result["outcome"] != "negotiated":
        if probe == "default":
            report.append(finding(asset, "network_transport", "handshake", "negotiated_probe",
                                  location, status="unknown", note="Default TLS handshake was inconclusive.",
                                  outcome=result["outcome"], probe=probe))
        return report

    if probe == "default" and result["protocol"] != "TLSv1.3":
        report.append(finding(asset, "network_transport", "tls_version", "negotiated", location,
                              result["protocol"], status="migration_needed",
                              note="The default probe negotiated an earlier TLS version. Review the path to TLS 1.3.", probe=probe))
    for use, key in (("key_establishment", "group"), ("signature", "signature"), ("symmetric", "cipher")):
        algorithm = result[key]
        if algorithm:
            status, note = assess_algorithm(asset["profile"], "network_transport", use, algorithm)
            if probe == "classical_tls13" and use == "key_establishment" and status == "migration_needed":
                status, note = "review_required", (
                    "Classical-only TLS 1.3 negotiation succeeded when explicitly offered. " + note
                )
            report.append(finding(asset, "network_transport", use, "negotiated",
                                  location, algorithm, status=status, note=note, probe=probe))
        elif probe == "default":
            report.append(finding(asset, "network_transport", use, "negotiated", location,
                                  status="unknown", note="OpenSSL did not report an algorithm for this use.", probe=probe))
    for cert in result["certificates"]:
        for field, role in (("key", "certificate_public_key"), ("signature", "issuer_signature")):
            algorithm = cert[field]
            classified = cert["curve"] if field == "key" and cert["curve"] else algorithm
            use = "key_establishment" if field == "key" and algorithm.upper().startswith(("MLKEM", "ML-KEM")) else "signature"
            status, note = assess_algorithm(asset["profile"], "pki", use, classified)
            report.append(finding(asset, "pki", use, "presented_certificate", location, algorithm,
                                  status=status, note=note, probe=probe, chain_index=cert["index"], role=role,
                                  key_bits=cert["bits"] if field == "key" else None,
                                  curve=cert["curve"] if field == "key" else ""))
    if result["verification_code"] != 0 or not result["certificates"] or len(result["certificates"]) != result["certificates_sent"]:
        report.append(finding(asset, "pki", "certificate_verification", "negotiated_probe",
                              location, status="review_required",
                              note="Review certificate trust, name, or completeness for this observation.",
                              probe=probe, verification_code=result["verification_code"]))
    return report


def probe_tls(asset, endpoint, location, ip, executable, groups, timeout, ca_file):
    base = tls_arguments(endpoint, ip, ca_file)
    probes = {"default": []}
    probes.update({group: ["-tls1_3", "-groups", group] for group in groups})
    probes["classical_tls13"] = ["-tls1_3", "-groups", "X25519:P-256:P-384:ffdhe2048"]
    if asset["profile"] == "cnsa2":
        probes[CNSA_PROBE] = ["-tls1_3", "-groups", "MLKEM1024", "-ciphersuites", CNSA_CIPHER, "-sigalgs", "MLDSA87"]
    results = {}
    findings = []
    for probe, flags in probes.items():
        if probe == CNSA_PROBE and "MLKEM1024" not in groups:
            result = {"outcome": "local_group_unavailable"}
        else:
            result = parse_tls(*openssl_call(executable, base + flags, timeout))
        results[probe] = result
        findings.extend(tls_findings(asset, location, result, probe))
        if probe == "default" and result["outcome"] in {"connection_refused", "unreachable", "unexpected_protocol", "timeout"}:
            break
    if results["default"]["outcome"] == "negotiated" and not any(
        result["outcome"] == "negotiated" and normalize(result["group"]) in TLS_PQ
        for result in results.values()
    ):
        findings.append(finding(asset, "network_transport", "key_establishment", "negotiated_probe",
                                location, status="review_required",
                                note="A post-quantum TLS group was not demonstrated by the recorded probes."))
    return results, findings


def read_ssh_proposal(connection, deadline):
    """Read the server's identification and first KEXINIT without attempting login."""
    buffer = bytearray()

    def receive(limit):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        connection.settimeout(remaining)
        data = connection.recv(limit)
        if not data:
            raise ValueError("peer_closed")
        buffer.extend(data)

    for _ in range(50):
        while b"\n" not in buffer and len(buffer) < 512:
            receive(512 - len(buffer))
        end = buffer.find(b"\n")
        if end < 0:
            raise ValueError("invalid_ssh_banner")
        line = bytes(buffer[:end]).rstrip(b"\r")
        del buffer[:end + 1]
        if line.startswith((b"SSH-2.0-", b"SSH-1.99-")) and end <= 254:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            connection.settimeout(remaining)
            connection.sendall(b"SSH-2.0-PQCInventory\r\n")
            break
    else:
        raise ValueError("invalid_ssh_banner")

    while len(buffer) < 5:
        receive(5 - len(buffer))
    size, pad = struct.unpack_from(">IB", buffer)
    if not 12 <= size <= 35000 or (size + 4) % 8 or not 4 <= pad < size - 1:
        raise ValueError("invalid_ssh_packet")
    while len(buffer) < size + 4:
        receive(size + 4 - len(buffer))
    payload = bytes(buffer[5:size + 4 - pad])
    if not payload or payload[0] != 20:
        raise ValueError("ssh_kexinit_unavailable")
    cursor = 17
    lists = []
    for _ in range(10):
        if cursor + 4 > len(payload):
            raise ValueError("invalid_ssh_kexinit")
        size = int.from_bytes(payload[cursor:cursor + 4], "big")
        cursor += 4
        if cursor + size > len(payload):
            raise ValueError("invalid_ssh_kexinit")
        value = payload[cursor:cursor + size].decode("ascii")
        names = value.split(",") if value else []
        if len(names) > 128 or any(not re.fullmatch(SAFE_TOKEN, name) for name in names):
            raise ValueError("invalid_ssh_kexinit")
        lists.append(names)
        cursor += size
    if len(payload) != cursor + 5 or not lists[0] or not lists[1]:
        raise ValueError("invalid_ssh_kexinit")
    return dict(zip(
        ("kex", "host_keys", "ciphers_client_to_server", "ciphers_server_to_client",
         "macs_client_to_server", "macs_server_to_client"),
        lists,
    ))


def probe_ssh(asset, location, family, sockaddr, timeout):
    try:
        deadline = time.monotonic() + timeout
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(sockaddr)
            proposal = read_ssh_proposal(connection, deadline)
    except (OSError, ValueError) as error:
        if isinstance(error, TimeoutError):
            outcome = "timeout"
        elif isinstance(error, UnicodeError):
            outcome = "invalid_ssh_kexinit"
        elif isinstance(error, ValueError):
            outcome = str(error)
        elif isinstance(error, ConnectionRefusedError):
            outcome = "connection_refused"
        else:
            outcome = "connection_error"
        return {"advertisement": {"outcome": outcome}}, [
            finding(asset, "network_transport", "ssh_advertisement", "advertised", location,
                    status="unknown", note="Could not read an SSH server proposal.", outcome=outcome)
        ]

    findings = []
    reported_names = {}
    for field, use in (("kex", "key_establishment"), ("host_keys", "signature")):
        names = [name for name in proposal[field] if not name.startswith(("kex-strict-", "ext-info-"))]
        reported_names[field] = names
        assessments = [(name, *assess_algorithm(asset["profile"], "network_transport", use, name)) for name in names]
        for name, status, note in assessments:
            if status == "migration_needed":
                status, note = "review_required", (
                    "Server advertises a classical option. Confirm negotiation policy with representative clients. "
                    + note
                )
            findings.append(finding(asset, "network_transport", use, "advertised", location,
                                    name, status=status, note=note))
        if assessments and all(status == "migration_needed" for _, status, _ in assessments):
            findings.append(finding(asset, "network_transport", use, "advertised", location,
                                    status="migration_needed", note="Only recognized classical options were advertised for this use."))
    if asset["profile"] == "cnsa2":
        cnsa_kex = reported_names["kex"][:1] == ["mlkem1024-sha384"]
        cnsa_signature = reported_names["host_keys"][:1] == ["ssh-mldsa87"]
        cnsa_cipher = all(
            proposal[field][:1] in (["AEAD_AES_256_GCM"], ["aes256-gcm@openssh.com"])
            for field in ("ciphers_client_to_server", "ciphers_server_to_client")
        )
        status = "recorded" if cnsa_kex and cnsa_signature and cnsa_cipher else "review_required"
        findings.append(finding(asset, "network_transport", "ssh_profile", "advertised", location, status=status,
                                note="Compared preferred server options to the draft CNSA 2.0 SSH profile.",
                                preferred_kex_matches=cnsa_kex, preferred_host_key_matches=cnsa_signature,
                                preferred_ciphers_match=cnsa_cipher))
    return {"advertisement": {"outcome": "advertised", **proposal}}, findings


def scan_endpoint(asset, endpoint, executable, groups, timeout, ca_file):
    try:
        addresses = resolve(endpoint)
    except (OSError, ValueError):
        return {"target": endpoint, "addresses": [], "resolution": "failed"}, [
            finding(asset, "network_transport", "resolution", "discovery", label(endpoint),
                    status="unknown", note="No usable scoped address resolved.")
        ]
    results = []
    findings = []
    if len(addresses) > MAX_ADDRESSES:
        findings.append(finding(asset, "network_transport", "resolution", "discovery", label(endpoint),
                                status="unknown", note="Address limit reached. Some resolved addresses were not sampled.",
                                resolved_count=len(addresses)))
    for family, sockaddr in addresses[:MAX_ADDRESSES]:
        ip = sockaddr[0]
        location = label(endpoint, ip)
        if endpoint["protocol"] == "ssh":
            probes, evidence = probe_ssh(asset, location, family, sockaddr, timeout)
        else:
            probes, evidence = probe_tls(asset, endpoint, location, ip, executable, groups, timeout, ca_file)
        results.append({"address": ip, "probes": probes})
        findings.extend(evidence)
    return {"target": endpoint, "addresses": results, "resolved_count": len(addresses)}, findings
