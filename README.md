# DON'T PANIC // PQC Scanner

**Find the cryptography that needs to change before your post-quantum migration.**

PQC Scanner checks your approved TLS and SSH services and looks for cryptography in application source. The local workbench shows what each check observed, what it missed, and which migration tasks are open.

[![Try the demo](https://img.shields.io/badge/Try%20the-demo-426536?style=for-the-badge&labelColor=1b211c)](#try-the-demo)
[![Run a live scan](https://img.shields.io/badge/Run%20a-live%20scan-426536?style=for-the-badge&labelColor=1b211c)](#run-a-live-scan)
[![Check a public hostname](https://img.shields.io/badge/Check%20a-public%20hostname-426536?style=for-the-badge&labelColor=1b211c)](https://mahdihedhli.github.io/PQC-Scanner/)
[![Scope reference](https://img.shields.io/badge/Read%20the-scope%20reference-303e34?style=for-the-badge&labelColor=1b211c)](docs/scanner.md)

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-426536?style=flat-square&labelColor=1b211c)](#try-the-demo)
[![OpenSSL 3.5+ for live TLS](https://img.shields.io/badge/OpenSSL-3.5%2B-426536?style=flat-square&labelColor=1b211c)](#run-a-live-scan)
[![MIT source code license](https://img.shields.io/badge/Code%20license-MIT-426536?style=flat-square&labelColor=1b211c)](LICENSE)

![DON'T PANIC // PQC Scanner showing a simulated scan, remediation queue, coverage gaps, and scan actions](docs/workbench-demo.png)

*The screenshot uses simulated data. Demo mode runs entirely offline.*

## Check a public HTTPS hostname

**GitHub Pages** · [https://mahdihedhli.github.io/PQC-Scanner/](https://mahdihedhli.github.io/PQC-Scanner/)

1. Enter one public hostname you control and select **Generate proof**. For a `username.github.io/repository/` site, enter `username.github.io` as the hostname and the repository name under **GitHub Pages project site**.
2. Download and publish the proof file at the exact HTTPS URL shown on the page.
3. Select **Run TLS check** in the same tab within 20 minutes. Remove the proof file when you’re done.

The check reports the negotiated TLS version and key exchange, the leaf certificate’s public key, and the algorithm used to sign that certificate. It uses one verified connection on port 443. Another client, address, or CDN edge may negotiate differently. Use the local workbench for private endpoints, SSH, and application inventory.

## Try the demo

Requires **Python 3.10 or later** on macOS or Linux. The demo uses the standard library and runs offline.

```sh
git clone https://github.com/MahdiHedhli/PQC-Scanner.git
cd PQC-Scanner
python3 -m pqc_inventory.workbench --demo
```

Open the loopback URL printed in the terminal, usually [http://127.0.0.1:8765/](http://127.0.0.1:8765/). Sign in as `operator` using the generated access key at the path printed in the terminal. Select **Run simulated scan**, explore the evidence, or edit a task. Press **Ctrl+C** to close the demo.

## Run a live scan

Run these commands from the repository. Live TLS checks require **OpenSSL 3.5 or later**.

```sh
mkdir -m 700 .local
cp examples/scope.json .local/scope.json
cp examples/app.py .local/app.py
chmod 600 .local/scope.json
```

1. Edit `.local/scope.json` to list hosts, ports, and applications you’re authorized to assess. Replace or remove the sample source path.
2. Start the workbench with `python3 -m pqc_inventory.workbench`. Use `--source-base /path/to/approved/source` if your source roots are outside the scope file’s directory. Use `--openssl /path/to/openssl` to select an executable or `--ca-file /path/to/ca.pem` to supply a PEM trust bundle. Otherwise verification uses the trust store configured for the selected OpenSSL installation.
3. Open the printed URL. Sign in as `operator` using the access key from the file printed in the terminal.
4. Check **Scoped assets** under **Scan history**, then select **Run scoped scan**. Review findings under **Assets & evidence** and export CSV or JSON.

[CLI usage, scope examples, and scanner options](docs/scanner.md)

## What the evidence shows

| Evidence | What you can decide |
| --- | --- |
| Default, post-quantum, and classical-only TLS 1.3 probes | Which key exchange succeeded and whether the tested TLS 1.3 classical-only offer was accepted |
| TLS certificate keys, signatures, and trust results | Which authentication or PKI dependencies need separate migration work |
| SSH algorithm advertisements | Which server options are offered and where real-client validation is still needed |
| Source matches and imported records | Which application, signing, firmware, or vendor dependencies need review |
| Coverage gaps and scan history | What remains unassessed and the evidence from each recorded run |

The enterprise profile uses NIST’s revised cryptographic algorithm transition schedule published on December 30, 2026. The CNSA 2.0 profile includes checks derived from published protocol drafts. A successful hybrid handshake applies to key establishment on that connection. Formal compliance requires independent assessment of the system and its applicable profile. [NIST cryptographic algorithm transitions](https://csrc.nist.gov/projects/crypto-transitions) · [NSA transition guidance](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/)

## Migration priorities after the December 30, 2026 joint statement

ODNI, ONCD, NSA, CISA, and NIST advised accelerated post-quantum migration for these algorithms when they protect sensitive information:

| Priority | Algorithms | Scanner treatment |
| --- | --- | --- |
| Immediate mitigation | DSA; deprecated Diffie-Hellman groups such as IKE groups 22, 23, and 24; elliptic-curve pairing-based cryptography | `migration_needed`, with advice to reconfigure, apply compensating controls, or add protection layers until full migration. Assets with these observations are prioritized `high`. |
| Quick transition | Prime-field elliptic curves other than P-384 or P-521, including ECDH P-256, ECDSA P-256, and Ed25519 | `migration_needed`, with NIST’s current deprecation and the December 31, 2027 disallowance. |
| Remaining classical public-key | RSA, P-384, P-521, and other quantum-vulnerable algorithms still on NIST’s later schedule | `migration_needed`, with the 2028 deprecation and 2032 disallowance dates. |

Replacement targets are ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) for key establishment, and ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) or SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) for signatures. Where an interim step is needed, use algorithms that remain approved in NIST’s revised guidelines. National security systems should migrate to CNSA 2.0, or to CNSA 1.0 until CNSA 2.0 implementations are feasible. High-value assets, long-lived confidentiality, trust and authentication keys, internet exposure, and time to transition remain part of prioritization.

### NIST deprecation timeline

NIST’s [Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions) page, updated December 30, 2026, supersedes the transition guidelines in SP 800-131A and NIST IR 8547:

- **Now:** elliptic-curve cryptography on curves smaller than 384 bits, including P-256 and Ed25519, is deprecated. Finite-field Diffie-Hellman and MQV with FIPS 186-type parameters, including IKE groups 22, 23, and 24, are disallowed. DSA signing is disallowed.
- **After December 31, 2027:** those elliptic curves are disallowed. The remaining exception is legacy use: verifying signatures and recomputing keys for information that is already protected.
- **After December 31, 2028:** other quantum-vulnerable public-key algorithms, such as RSA and elliptic-curve cryptography on P-384 and larger curves, are deprecated.
- **After December 31, 2032:** quantum-vulnerable public-key algorithms are planned to be generally disallowed.

### CNSA 2.0 and federal deadlines

NSA’s CNSA 2.0 FAQ (October 2026) states that CNSSP 15 requires CNSA 2.0 algorithms in all new NSS acquisitions by January 1, 2027, and that NSA expects new deployments to be CNSA 2.0 compliant from that date. By December 31, 2030, NSS equipment and services that cannot support CNSA 2.0 must be phased out unless granted an exception. By December 31, 2031, CNSA 2.0 algorithms are mandated for full quantum resistance unless otherwise noted.

[Executive Order 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/), signed June 22, 2026, directs OMB guidance requiring agencies to transition high value assets and high impact systems, excluding national security systems, to PQC for key establishment by December 31, 2030, and for digital signatures by December 31, 2031.

The workbench binds to loopback and runs only the scope supplied on disk. Scan and task records and the live access key live under `.local/`, or in the private directory selected with `--data`. Keep that directory out of source control. Run the workbench on the workstation where you review the results.

The workbench limits each run to 15 minutes. Start with a small scope and split large or slow inventories into separate runs. Save each completed inventory before changing the scope.

## Verify

```sh
python3 -m unittest discover -s tests -v
```

[Scanner reference](docs/scanner.md) · [Source code license](LICENSE)

## Citations

- [USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/), ODNI, ONCD, NSA, CISA, and NIST, December 30, 2026
- [NIST Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions) and [transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), updated December 30, 2026
- [NIST announcement: Accelerating Cryptographic Algorithm Transition Timelines](https://csrc.nist.gov/news/2026/accelerating-cryptographic-algorithm-transition), December 30, 2026
- [NSA CSA: Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), PP-26-4956, December 2026
- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NSA CNSA 2.0 and Quantum Computing FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF), October 2026
- [Executive Order 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/), June 22, 2026

Marvin brand artwork © DON’T PANIC // Threat Research. Included by permission for this project.
