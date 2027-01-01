import csv
import json
import os
import shutil
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from pqc_inventory.__main__ import gather_asset, main
from pqc_inventory.network import CNSA_PROBE, openssl_capabilities, parse_tls, probe_ssh, scan_endpoint, tls_findings
from pqc_inventory.policy import assess_algorithm, finding, priority
from pqc_inventory.scope import load_scope, parse_endpoint

ASSET = {"id": "svc", "profile": "enterprise"}


@contextmanager
def tls_server(openssl, key_algorithm, groups, tls_flag="-tls1_3"):
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = str(Path(tmp) / "cert.pem"), str(Path(tmp) / "key.pem")
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", key_algorithm, "-nodes", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert],
            capture_output=True, check=True, timeout=5,
        )
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        with subprocess.Popen(
            [openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-groups", groups, tls_flag,
             "-key", key, "-cert", cert, "-quiet"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as server:
            try:
                for _ in range(50):
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except ConnectionRefusedError:
                        time.sleep(0.02)
                else:
                    raise RuntimeError("Local TLS fixture did not start")
                yield parse_endpoint({"host": "127.0.0.1", "port": port, "server_name": "localhost"}), cert
            finally:
                server.terminate()


class ScopeAndPolicyTests(unittest.TestCase):
    def test_scope_expands_named_services(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_text(json.dumps({"schema_version": 1, "assets": [
                {"id": "node", "hosts": [{"host": "node.example", "protocols": ["ssh", "https"]}]}
            ]}))
            endpoints = load_scope(scope)[0]["endpoints"]
            self.assertEqual([endpoint["port"] for endpoint in endpoints], [22, 443])
            self.assertEqual(endpoints[1]["server_name"], "node.example")

    def test_source_roots_require_a_containing_approved_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "scopes"
            manifest.mkdir()
            approved = root / "approved"
            approved.mkdir()
            outside = approved / "app.py"
            outside.write_text('algo = "RS256"\n')
            (manifest / "aliased.py").symlink_to(outside)
            scope = manifest / "scope.json"
            for source in ("../approved/app.py", str(outside), "aliased.py"):
                scope.write_text(json.dumps({"schema_version": 1, "assets": [
                    {"id": "app", "source_roots": [source]}
                ]}))
                with self.subTest(source=source), self.assertRaisesRegex(ValueError, "outside the approved"):
                    load_scope(scope)
            scope.write_text(json.dumps({"schema_version": 1, "assets": [
                {"id": "app", "source_roots": [str(outside)]}
            ]}))
            out = root / "reports"
            self.assertEqual(main([str(scope), "--source-base", str(approved), "--out", str(out)]), 0)
            report = json.loads((out / "inventory.json").read_text())
            self.assertTrue(any(row["method"] == "source_match" for row in report["assets"][0]["findings"]))
            local = manifest / "actual"
            local.mkdir()
            (local / "app.py").write_text('algo = "RS256"\n')
            (manifest / "redirect").symlink_to(local, target_is_directory=True)
            scope.write_text(json.dumps({"schema_version": 1, "assets": [
                {"id": "app", "source_roots": ["redirect/app.py"]}
            ]}))
            out = root / "symlink-reports"
            self.assertEqual(main([str(scope), "--out", str(out)]), 0)
            collected = json.loads((out / "inventory.json").read_text())["assets"][0]
            self.assertEqual(collected["source_scans"][0]["unreadable"], 1)
            self.assertFalse(any(row["method"] == "source_match" for row in collected["findings"]))

    def test_rejects_invalid_targets(self):
        for raw in ({"host": "192.0.2.0/24"}, {"host": "-proxy"}, {"host": "ff02::1"}, {"host": "0177.0.0.1"},
                    {"host": "node.example", "port": True}, {"host": "node.example", "protocol": []}):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_endpoint(raw)

    def test_profiles_and_public_key_roles(self):
        for use, name in (("key_establishment", "RSA-OAEP"), ("key_establishment", "X25519"),
                          ("key_establishment", "FFDHE4096"), ("key_establishment", "ECMQV"),
                          ("signature", "RSA-4096"), ("signature", "RS256"), ("signature", "EdDSA"),
                          ("signature", "ecdsa_secp384r1_sha384"), ("signature", "ssh-dss")):
            with self.subTest(name=name):
                self.assertEqual(assess_algorithm("enterprise", "pki", use, name)[0], "migration_needed")
        self.assertEqual(assess_algorithm("enterprise", "network_transport", "symmetric", "AES-128")[0], "recorded")
        self.assertEqual(assess_algorithm("cnsa2", "network_transport", "symmetric", "TLS_AES_128_GCM_SHA256")[0], "review_required")
        self.assertEqual(assess_algorithm("cnsa2", "network_transport", "signature", "ssh-mldsa87")[0], "pqc_observed")
        self.assertEqual(assess_algorithm("cnsa2", "network_transport", "key_establishment", "X25519MLKEM768")[0], "review_required")
        self.assertEqual(assess_algorithm("enterprise", "network_transport", "key_establishment", "mlkem768x25519-sha256@openssh.com")[0], "pqc_observed")
        self.assertEqual(assess_algorithm("enterprise", "pki", "signature", "ecdsa_secp256r1_mldsa65")[0], "unknown")

    def test_usg_joint_statement_priorities(self):
        immediate = (
            ("signature", "DSA"), ("signature", "ssh-dss"), ("signature", "DSA-with-SHA256"),
            ("key_establishment", "IKE group 22"), ("key_establishment", "IKEv2 group 23"),
            ("key_establishment", "DH group 24"), ("key_establishment", "diffie-hellman-group1-sha1"),
            ("signature", "BLS12-381"), ("key_establishment", "BN254"),
        )
        accelerated = (
            ("key_establishment", "P-256"), ("key_establishment", "secp256r1"),
            ("key_establishment", "X25519"), ("key_establishment", "ecdh-sha2-nistp256"),
            ("signature", "ECDSA-P-256"), ("signature", "ecdsa_secp256r1_sha256"),
            ("signature", "ES256"), ("signature", "Ed25519"), ("signature", "ssh-ed25519"),
            ("signature", "prime256v1"),
        )
        later = (
            ("key_establishment", "P-384"), ("key_establishment", "P-521"),
            ("signature", "ecdsa_secp384r1_sha384"), ("signature", "Ed448"),
            ("signature", "RSA-3072"), ("key_establishment", "FFDHE3072"),
            ("key_establishment", "diffie-hellman-group14-sha256"),
        )
        for use, name in immediate:
            with self.subTest(name=name):
                status, note = assess_algorithm("enterprise", "pki", use, name)
                self.assertEqual(status, "migration_needed")
                self.assertIn("Immediate mitigation", note)
        for use, name in accelerated:
            with self.subTest(name=name):
                status, note = assess_algorithm("enterprise", "network_transport", use, name)
                self.assertEqual(status, "migration_needed")
                self.assertIn("December 31, 2027", note)
                self.assertNotIn("Immediate mitigation", note)
        for use, name in later:
            with self.subTest(name=name):
                status, note = assess_algorithm("enterprise", "pki", use, name)
                self.assertEqual(status, "migration_needed")
                self.assertIn("December 31, 2028", note)
                self.assertNotIn("Immediate mitigation", note)
        self.assertEqual(assess_algorithm("enterprise", "network_transport", "key_establishment", "ML-KEM-768")[0], "pqc_observed")
        self.assertEqual(assess_algorithm("enterprise", "network_transport", "key_establishment", "X25519MLKEM768")[0], "pqc_observed")
        self.assertEqual(assess_algorithm("enterprise", "pki", "signature", "ML-DSA-65")[0], "pqc_observed")
        asset = {
            "id": "edge", "profile": "enterprise", "firmware_root": "updatable",
            "criticality": "standard", "data_lifetime": "short_lived",
            "exposure": "internal", "dependency_reach": "limited",
        }
        dsa = finding(asset, "pki", "signature", "imported", "record", "DSA")
        self.assertEqual(priority(asset, [dsa]), "high")
        p384 = finding(asset, "pki", "signature", "imported", "record", "ecdsa_secp384r1_sha384")
        self.assertEqual(priority(asset, [p384]), "standard")

    def test_source_matches_include_joint_statement_advice(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app"
            app.mkdir()
            (app / "crypto.py").write_text(
                "sig = 'DSA'\nkex = 'IKE group 22'\ncurve = 'Ed25519'\npairing = 'BLS12-381'\n"
            )
            scope = root / "scope.json"
            scope.write_text(json.dumps({"schema_version": 1, "assets": [
                {"id": "app", "source_roots": ["app"]}
            ]}))
            output = root / "reports"
            self.assertEqual(main([str(scope), "--out", str(output)]), 0)
            findings = json.loads((output / "inventory.json").read_text())["assets"][0]["findings"]
            notes = " ".join(item["note"] for item in findings if item["method"] == "source_match")
            self.assertIn("Immediate mitigation", notes)
            self.assertIn("December 31, 2027", notes)
            self.assertTrue(any(item["algorithm"] == "DSA" for item in findings))
            self.assertTrue(any(item["algorithm"] == "IKE DH group 22/23/24" for item in findings))

    def test_source_pqc_and_curve_labels_keep_policy_advice(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app"
            app.mkdir()
            (app / "crypto.py").write_text(
                "pq = 'ML-DSA-65'\nslh = 'SLH-DSA-SHA2-128s'\n"
                "legacy = 'DSA'\nbig = 'ES384'\nhuge = 'ES512'\nsmall = 'ES256'\n"
            )
            scope = root / "scope.json"
            scope.write_text(json.dumps({"schema_version": 1, "assets": [
                {"id": "app", "source_roots": ["app"]}
            ]}))
            output = root / "reports"
            self.assertEqual(main([str(scope), "--out", str(output)]), 0)
            findings = [
                item for item in json.loads((output / "inventory.json").read_text())["assets"][0]["findings"]
                if item["method"] == "source_match"
            ]
            algorithms = {item["algorithm"] for item in findings}
            self.assertIn("ML-DSA", algorithms)
            self.assertIn("SLH-DSA", algorithms)
            self.assertIn("DSA", algorithms)
            self.assertEqual(
                [item["algorithm"] for item in findings if item["details"].get("line") == 1],
                ["ML-DSA"],
            )
            self.assertEqual(
                [item["algorithm"] for item in findings if item["details"].get("line") == 2],
                ["SLH-DSA"],
            )
            mldsa = next(item for item in findings if item["algorithm"] == "ML-DSA")
            slhdsa = next(item for item in findings if item["algorithm"] == "SLH-DSA")
            self.assertNotIn("Immediate mitigation", mldsa["note"])
            self.assertNotIn("Immediate mitigation", slhdsa["note"])
            self.assertIn("ML-DSA was observed for signing or authentication.", mldsa["note"])
            self.assertIn("SLH-DSA signing algorithm was observed", slhdsa["note"])
            p384 = next(item for item in findings if item["algorithm"] == "ECDSA P-384")
            p521 = next(item for item in findings if item["algorithm"] == "ECDSA P-521")
            p256 = next(item for item in findings if item["algorithm"] == "ECDSA P-256")
            self.assertIn("December 31, 2028", p384["note"])
            self.assertNotIn("December 31, 2027", p384["note"])
            self.assertIn("December 31, 2028", p521["note"])
            self.assertIn("December 31, 2027", p256["note"])

    def test_named_curve_wins_over_hash_and_brainpool_maps_by_size(self):
        status, note = assess_algorithm("enterprise", "pki", "signature", "ECDSA-P384-with-SHA256")
        self.assertEqual(status, "migration_needed")
        self.assertIn("December 31, 2028", note)
        self.assertNotIn("December 31, 2027", note)
        status, note = assess_algorithm("enterprise", "pki", "signature", "ECDSA-P521-with-SHA256")
        self.assertEqual(status, "migration_needed")
        self.assertIn("December 31, 2028", note)
        status, note = assess_algorithm("enterprise", "pki", "signature", "brainpoolP384r1")
        self.assertEqual(status, "migration_needed")
        self.assertIn("December 31, 2028", note)
        self.assertIn("not NIST SP 800-186", note)
        status, note = assess_algorithm("enterprise", "pki", "signature", "brainpoolP256r1")
        self.assertEqual(status, "migration_needed")
        self.assertIn("December 31, 2027", note)
        self.assertIn("not NIST SP 800-186", note)
        status, note = assess_algorithm("enterprise", "pki", "signature", "sect571r1")
        self.assertEqual(status, "migration_needed")
        self.assertIn("December 31, 2028", note)
        status, note = assess_algorithm("enterprise", "pki", "key_establishment", "brainpoolP384r1")
        self.assertEqual(status, "migration_needed")
        self.assertIn("December 31, 2028", note)

    def test_ssh_dss_certificate_identifier_raises_priority(self):
        asset = {
            "id": "edge", "profile": "enterprise", "firmware_root": "updatable",
            "criticality": "standard", "data_lifetime": "short_lived",
            "exposure": "internal", "dependency_reach": "limited",
        }
        plain = finding(asset, "network_transport", "signature", "advertised", "ssh", "ssh-dss")
        cert = finding(asset, "network_transport", "signature", "advertised", "ssh", "ssh-dss-cert-v01@openssh.com")
        self.assertEqual(plain["status"], "migration_needed")
        self.assertIn("Immediate mitigation", cert["note"])
        self.assertEqual(priority(asset, [plain]), "high")
        self.assertEqual(priority(asset, [cert]), "high")

    def test_mixed_endpoint_evidence_marks_coverage_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_text(json.dumps({"schema_version": 1, "assets": [
                {"id": "mixed", "endpoints": [{"host": "192.0.2.1"}, {"host": "192.0.2.2"}]}
            ]}))
            asset = load_scope(scope)[0]
            first, second = asset["endpoints"]
            probe = {"outcome": "negotiated"}
            observed = {"target": first, "resolved_count": 1, "addresses": [{"probes": {"default": probe}}]}
            failed = {"target": second, "addresses": [], "resolution": "failed"}
            rows = [
                finding(asset, "network_transport", "key_establishment", "negotiated", "demo", "X25519"),
                finding(asset, "pki", "signature", "presented_certificate", "demo", "RSA-2048"),
            ]
            with patch("pqc_inventory.__main__.scan_endpoint", side_effect=[(observed, rows), (failed, [])]):
                result = gather_asset(asset, True, "", [], 1, None, scope.parent)
            self.assertEqual(result["coverage"]["network_transport"], "partial")
            self.assertEqual(result["coverage"]["pki"], "partial")

    def test_offline_cli_writes_private_reports_and_limits_source_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app"
            app.mkdir()
            (app / "sample.py").write_text('key = "RS256"  # SECRET-MUST-NOT-APPEAR\n')
            hidden = root / "unscoped.py"
            hidden.write_text('key = "Ed25519"\n')
            (app / "link.py").symlink_to(hidden)
            scope = root / "scope.json"
            scope.write_text(json.dumps({"schema_version": 1, "assets": [
                {"id": "=demo", "source_roots": ["app"], "endpoints": [{"host": "localhost"}],
                 "evidence": [{"domain": "firmware_signing", "state": "verified", "use": "signature",
                               "algorithm": "RSA-3072", "reference": "firmware release record"}]}
            ]}))
            output = root / "reports"
            with patch("pqc_inventory.__main__.scan_endpoint", side_effect=AssertionError):
                self.assertEqual(main([str(scope), "--out", str(output)]), 0)
            raw_report = (output / "inventory.json").read_text()
            self.assertNotIn("SECRET-MUST-NOT-APPEAR", raw_report)
            self.assertNotIn("Ed25519", raw_report)
            report = json.loads(raw_report)["assets"][0]
            self.assertEqual(report["endpoints"][0]["resolution"], "not_run")
            self.assertEqual(report["coverage"]["application_crypto"], "review_pending")
            self.assertEqual(report["coverage"]["pki"], "unassessed")
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((output / "findings.csv").stat().st_mode), 0o600)
            with (output / "findings.csv").open(newline="") as file:
                findings = list(csv.DictReader(file))
            self.assertTrue(all(item["asset_id"] == "'=demo" for item in findings))
            self.assertTrue(any(item["algorithm"] == "RSA-3072" and item["status"] == "migration_needed"
                                for item in findings))


class NetworkTests(unittest.TestCase):
    def test_older_openssl_group_and_ec_certificate_format(self):
        data = """---
Certificate chain
 0 s:CN=localhost
   i:CN=localhost
   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256
-----BEGIN CERTIFICATE-----
cGVt
-----END CERTIFICATE-----
---
Peer signature type: ecdsa_secp256r1_sha256
Peer Temp Key: X25519, 253 bits
New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
Protocol: TLSv1.3
Verify return code: 0 (ok)
"""
        result = parse_tls(0, data)
        self.assertEqual(result["group"], "X25519")
        self.assertEqual(result["certificates"][0]["curve"], "prime256v1")
        altered = data.replace("New, TLSv1.3", "New, SSLv3").replace("Protocol: TLSv1.3", "Protocol: TLSv1.2")
        self.assertEqual(parse_tls(0, altered)["protocol"], "TLSv1.2")
        no_tmp_key = altered.replace("Peer Temp Key: X25519, 253 bits\n", "")
        self.assertEqual(parse_tls(0, no_tmp_key + "Negotiated TLS1.3 group: X25519MLKEM768\n")["group"], "")
        for cipher in ("AES128-CCM", "CAMELLIA128-SHA"):
            self.assertEqual(parse_tls(0, no_tmp_key.replace("TLS_AES_128_GCM_SHA256", cipher))["group"], "RSA")
        self.assertNotEqual(parse_tls(1, data)["outcome"], "negotiated")
        findings = tls_findings(ASSET, "demo", parse_tls(0, data), "default")
        certificate_notes = " ".join(
            item["note"] for item in findings if item["method"] == "presented_certificate"
        )
        self.assertIn("December 31, 2027", certificate_notes)

    def test_ssh_reads_advertisement_without_authentication(self):
        options = [
            b"mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com",
            b"ssh-ed25519,rsa-sha2-512", b"aes256-gcm@openssh.com", b"aes256-gcm@openssh.com",
            b"hmac-sha2-256", b"hmac-sha2-256", b"none", b"none", b"", b"",
        ]
        payload = b"\x14" + bytes(16) + b"".join(struct.pack(">I", len(item)) + item for item in options) + bytes(5)
        pad = 4 + (-(len(payload) + 9) % 8)
        packet = struct.pack(">IB", len(payload) + pad + 1, pad) + payload + bytes(pad)
        received = []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)

            def respond():
                with listener.accept()[0] as peer:
                    peer.settimeout(5)
                    peer.sendall(b"SSH-2.0-TestService\r\n")
                    with peer.makefile("rb") as stream:
                        received.append(stream.readline(256))
                        peer.sendall(packet)
                        received.append(stream.read(1))

            server = threading.Thread(target=respond, daemon=True)
            server.start()
            result, findings = probe_ssh(ASSET, "ssh-demo", socket.AF_INET, listener.getsockname(), 3)
            server.join(5)
        self.assertEqual(received, [b"SSH-2.0-PQCInventory\r\n", b""])
        self.assertEqual(result["advertisement"]["outcome"], "advertised")
        self.assertTrue(any(item["status"] == "pqc_observed" for item in findings))
        self.assertTrue(any(item["use"] == "signature" and item["status"] == "migration_needed" for item in findings))

    def test_loopback_tls_classical_hybrid_and_cnsa(self):
        executable = shutil.which(os.environ.get("PQC_TEST_OPENSSL", "openssl"))
        if not executable:
            self.skipTest("OpenSSL 3.5+ unavailable")
        try:
            _, groups = openssl_capabilities(executable, 3)
        except ValueError as error:
            self.skipTest(str(error))
        if not {"X25519MLKEM768", "MLKEM1024"}.issubset(groups):
            self.skipTest("Local OpenSSL provider lacks the fixture's key exchange groups")
        cases = [
            ("rsa:2048", "X25519", "-tls1_2", "TLSv1.2", "x25519", "enterprise"),
            ("rsa:2048", "X25519MLKEM768:X25519", "-tls1_3", "TLSv1.3", "x25519mlkem768", "enterprise"),
            ("ML-DSA-87", "MLKEM1024", "-tls1_3", "TLSv1.3", "mlkem1024", "cnsa2"),
        ]
        for key, server_groups, tls_flag, protocol, group, profile in cases:
            with self.subTest(key=key, server_groups=server_groups), tls_server(executable, key, server_groups, tls_flag) as (endpoint, cert):
                result, findings = scan_endpoint({**ASSET, "profile": profile}, endpoint, executable, groups, 3, cert)
                probes = result["addresses"][0]["probes"]
                observation = probes["default"] if profile == "enterprise" else probes[CNSA_PROBE]
                self.assertEqual(observation["outcome"], "negotiated")
                self.assertEqual(observation["protocol"], protocol)
                self.assertEqual(observation["group"].lower(), group)
                self.assertEqual(observation["verification_code"], 0)
                self.assertEqual(observation["certificates_sent"], 1)
                if key.startswith("rsa"):
                    self.assertTrue(any(item["method"] == "presented_certificate" and item["status"] == "migration_needed"
                                        and item["details"]["key_bits"] == 2048 for item in findings))
                else:
                    self.assertTrue(any(item["use"] == "tls_profile" and item["status"] == "pqc_observed"
                                        for item in findings), observation)
                if server_groups == "X25519MLKEM768:X25519":
                    fallback = probes["classical_tls13"]
                    self.assertEqual(fallback["outcome"], "negotiated")
                    self.assertEqual(fallback["group"].lower(), "x25519")
                    self.assertTrue(any(item["use"] == "key_establishment" and item["status"] == "pqc_observed"
                                        for item in findings))
                if protocol == "TLSv1.2":
                    self.assertTrue(any(item["use"] == "tls_version" and item["status"] == "migration_needed"
                                        for item in findings))


if __name__ == "__main__":
    unittest.main()
