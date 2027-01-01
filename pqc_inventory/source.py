"""Find review candidates in local application source and configuration."""

import os
import re
import stat
from contextlib import closing, contextmanager
from pathlib import Path

from .policy import assess_algorithm, finding
from .scope import validate_source_path

MAX_BYTES = 1024 * 1024
MAX_ENTRIES = 100_000
MAX_HITS = 500
EXTENSIONS = {
    ".py", ".go", ".rs", ".java", ".kt", ".js", ".mjs", ".ts", ".tsx", ".c", ".cpp", ".h",
    ".cs", ".rb", ".php", ".swift", ".sh", ".conf", ".cfg", ".ini", ".toml", ".yaml", ".yml",
    ".xml", ".json", ".tf", ".gradle", ".mod", ".txt",
}
SKIP_DIRS = {
    "node_modules", "vendor", "venv", "build", "target", "dist", "__pycache__", "secrets",
}
RULES = (
    ("RSA", "", r"RSA(?:[-_ ]?(?:2048|3072|4096|OAEP|PSS))?|RS(?:256|384|512)|PS(?:256|384|512)|RSAEncryption|SHA(?:256|384|512)withRSA|crypto/rsa"),
    ("ECDSA P-256", "signature", r"ES256|ECDSA[-_ ]?P-256|ecdsa[-_]?secp256r1|SHA256withECDSA"),
    ("ECDSA P-384", "signature", r"ES384|ECDSA[-_ ]?P-384|ecdsa[-_]?secp384r1|SHA384withECDSA"),
    ("ECDSA P-521", "signature", r"ES512|ECDSA[-_ ]?P-521|ecdsa[-_]?secp521r1|SHA512withECDSA"),
    ("ECDSA", "signature", r"ECDSA|crypto/ecdsa"),
    ("Ed25519", "signature", r"Ed25519(?:PrivateKey|PublicKey)?|ssh-ed25519|crypto/ed25519"),
    ("Ed448", "signature", r"Ed448(?:PrivateKey|PublicKey)?"),
    ("EdDSA", "signature", r"EdDSA"),
    ("DSA", "signature", r"(?<!ML[-_])(?<!SLH[-_])DSA|SHA(?:1|224|256)withDSA|crypto/dsa|ssh-dss|dsa\.generate_private_key"),
    ("IKE DH group 22/23/24", "key_establishment", r"IKE(?:v2)?[-_ ]?[Gg]roups?[-_ ]?2[234]|DH[-_ ]?[Gg]roups?[-_ ]?2[234]|RFC[-_ ]?5114"),
    ("DH/MQV", "key_establishment", r"DHE?|MQV|ECMQV|FFDHE(?:2048|3072|4096|6144|8192)|DiffieHellman|Diffie-Hellman|diffie-hellman-group\S*"),
    ("ECDH P-256", "key_establishment", r"ECDH[-_ ]?P-256|ecdh[-_]?sha2[-_]?nistp256|X25519(?:PrivateKey|PublicKey)?"),
    ("X448", "key_establishment", r"X448(?:PrivateKey|PublicKey)?"),
    ("ECDH", "key_establishment", r"ECDHE?|crypto/ecdh"),
    ("pairing-based cryptography", "signature", r"BLS12[-_]?381|BN254|BN256|pairing[-_ ]based"),
    ("ML-KEM", "key_establishment", r"ML[-_]?KEM(?:[-_]?(?:512|768|1024))?|X25519MLKEM768|SecP(?:256r1MLKEM768|384r1MLKEM1024)|crypto/mlkem"),
    ("ML-DSA", "signature", r"ML[-_]?DSA(?:[-_]?(?:44|65|87))?"),
    ("SLH-DSA", "signature", r"SLH[-_]?DSA"),
    ("AES-128", "symmetric", r"AES[-_]?128"),
    ("AES-192", "symmetric", r"AES[-_]?192"),
    ("AES-256", "symmetric", r"AES[-_]?256"),
    ("SHA-256", "hash", r"SHA[-_]?256"),
    ("crypto_library", "", r"OpenSSL|libcrypto|BouncyCastle|org\.bouncycastle|libsodium|liboqs|oqs-provider|PyCryptodome|golang\.org/x/crypto|rustls|aws-lc-rs|python-cryptography|cryptography\.hazmat"),
)
MATCHERS = [
    (algorithm, use, re.compile(r"(?<![A-Za-z0-9])(?:" + expression + r")(?![A-Za-z0-9])", re.I))
    for algorithm, use, expression in RULES
]


@contextmanager
def open_directory(start, relative):
    descriptor = os.dup(start)
    try:
        for component in relative.parts:
            next_descriptor = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        yield descriptor
    finally:
        os.close(descriptor)


def source_files(root, base_fd, stats):
    pending = [root]
    while pending and stats["entries"] < MAX_ENTRIES:
        path = pending.pop()
        name = path.name or "."
        stats["entries"] += 1
        try:
            with open_directory(base_fd, path.parent) as parent:
                item = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if stat.S_ISDIR(item.st_mode):
                    remaining = MAX_ENTRIES - stats["entries"] - len(pending)
                    with open_directory(parent, Path(name)) as directory, os.scandir(directory) as children:
                        listed = []
                        for index, child in enumerate(children):
                            if index >= remaining:
                                stats["truncated"] = True
                                break
                            if not child.name.startswith(".") and child.name not in SKIP_DIRS:
                                listed.append(path / child.name)
                    pending.extend(sorted(listed, reverse=True))
                elif stat.S_ISREG(item.st_mode) and (
                    path.suffix.lower() in EXTENSIONS or path.name in {"Dockerfile", "Makefile", "sshd_config"}
                ):
                    yield path, parent, item
                else:
                    stats["skipped"] += 1
        except OSError:
            stats["unreadable"] += 1
    if pending:
        stats["truncated"] = True


def read_source(name, parent, expected):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(descriptor, "rb") as file:
        current = os.fstat(file.fileno())
        if not stat.S_ISREG(current.st_mode) or not os.path.samestat(current, expected):
            return None
        return file.read(MAX_BYTES + 1)


def scan_source(asset, root, source_base):
    stats = {"root": str(root), "entries": 0, "files": 0, "skipped": 0, "unreadable": 0,
             "unscanned_files": 0, "truncated": False}
    results = []
    try:
        relative = validate_source_path(root, source_base).relative_to(source_base)
        base_fd = os.open(source_base.resolve(), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (OSError, ValueError):
        stats["unreadable"] += 1
    else:
        try:
            collect(asset, source_base, relative, base_fd, stats, results)
        finally:
            os.close(base_fd)
    return stats, results


def collect(asset, source_base, relative, base_fd, stats, results):
    with closing(source_files(relative, base_fd, stats)) as files:
        for path, parent, expected in files:
            try:
                data = read_source(path.name, parent, expected)
            except OSError:
                stats["unreadable"] += 1
                continue
            if data is None or len(data) > MAX_BYTES or b"\x00" in data:
                stats["unscanned_files"] += 1
                continue
            try:
                lines = data.decode("utf-8-sig").splitlines()
            except UnicodeError:
                stats["unscanned_files"] += 1
                continue
            stats["files"] += 1
            for number, line in enumerate(lines, 1):
                for algorithm, use, matcher in MATCHERS:
                    if not matcher.search(line):
                        continue
                    note = "Verify the referenced code, dependency, or configuration in the deployed application."
                    assess_use = use or ("signature" if algorithm == "RSA" else "")
                    if assess_use:
                        _, policy_note = assess_algorithm(
                            asset["profile"], "application_crypto", assess_use, algorithm,
                        )
                        if policy_note:
                            note = f"{note} {policy_note}"
                    results.append(finding(asset, "application_crypto", use, "source_match", str(source_base / path),
                                           algorithm, status="review_required", note=note, line=number))
                    if len(results) >= MAX_HITS:
                        stats["truncated"] = True
                        return
