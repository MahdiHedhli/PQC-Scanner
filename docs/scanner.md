# Post-quantum cryptography inventory

Discover and qualify cryptographic dependencies on scoped services and local applications. The scanner writes a JSON inventory and a spreadsheet-ready CSV with evidence and a migration queue. It uses the Python standard library. Live TLS requires OpenSSL 3.5 or later. Use Python 3.10 or later on macOS or Linux.

## Run an inventory

From the repository root, run the example against the bundled source fixture and evidence with no network activity.

```sh
python3 -m pqc_inventory examples/scope.json --out inventory-run-offline
```

Copy the example into your scope and replace its sample assets with the systems you are authorized to inventory. Use a new output directory for each run.

```sh
python3 -m pqc_inventory scope.json --network --out inventory-run-01
```

Specify `--openssl /absolute/path/to/openssl` if your default executable lacks the required features. For private TLS infrastructure, pass a PEM CA bundle with `--ca-file`. The scanner records certificate verification failures and gathers the advertised algorithms for review. It does not send application credentials or user data. DNS lookup time is controlled by the system resolver. Set `--workers 1` for serial collection and use `--timeout` to set the time limit per connection.

## Scope format

The top-level object requires `schema_version: 1` and an `assets` array. Each asset needs a unique `id`. Use IDs from your CMDB or asset inventory so each observation maps back to an owner and deployed service.

| Asset field | Meaning |
| --- | --- |
| `owner` | Team or person responsible for migration |
| `make`, `model`, `patch_level` | Deployed product and release information |
| `profile` | `enterprise` by default. Use `cnsa2` for an asset subject to CNSA 2.0 |
| `criticality` | `standard`, `high`, `critical`, or `unknown` |
| `exposure` | `internal`, `external`, or `unknown` |
| `data_lifetime` | `short_lived`, `long_lived`, or `unknown`. Apply your organization's retention and confidentiality criteria |
| `firmware_root` | `updatable`, `fixed`, `not_applicable`, or `unknown` |
| `dependency_reach` | `shared`, `limited`, or `unknown`. Use `shared` for common infrastructure or widely depended-on services |
| `endpoints` | Explicit `host`, `protocol`, optional `port` and optional TLS `server_name`. Add separate entries for each TLS virtual host or distinct path, such as a load balancer and its application origin |
| `hosts` | Discover named services on specific hosts. For example, `{"host":"server.example.internal","protocols":["https","ssh"]}` qualifies those two standard ports |
| `source_roots` | Local files or directories. Use paths relative to the scope file within its directory. For another directory, supply absolute source paths and pass `--source-base` to approve their containing directory |
| `evidence` | Owner-provided records from tooling or review, using the fields below |

The supported transports and default ports are TLS/HTTPS (443), SSH (22), SMTP STARTTLS (25), IMAP STARTTLS (143), LDAP STARTTLS (389), and PostgreSQL TLS negotiation (5432). Enter a literal IP or ASCII DNS name as `host` and make a separate entry for each SNI name if services share an address. DNS lookups are pinned to the returned addresses for each endpoint. Each scan samples up to 32 addresses per endpoint and records when this limit leaves some addresses untested.

An evidence record requires a `domain`, `state`, and `reference`. Use `verified` for an independently verified algorithm and include `algorithm` and `use` (`key_establishment`, `signature`, `symmetric`, or `hash`). Other states are `vendor_reported`, `review_required`, and `not_applicable`. Optional `notes` can record the component/version, validation identifier, and a dependency or procurement decision. The scanner stores these strings in the report. Use an internal record ID or link and omit credentials.

Evidence domains are `network_transport`, `vpn_ipsec`, `wireless`, `application_crypto`, `pki`, `identity_credentials`, `data_at_rest`, `software_signing`, `firmware_signing`, `hardware_root_of_trust`, and `vendor_readiness`. For instance, a verified RSA-3072 firmware signature is an evidence record with `domain: firmware_signing`, `state: verified`, `algorithm: RSA-3072`, and `use: signature`.

## Read the results

- **TLS** records the default negotiation with this OpenSSL client, individual ML-KEM and hybrid group probes supported by the client, and a TLS 1.3 classical-only probe. It records negotiated transport algorithms separately from TLS authentication and the public-key and issuer-signature algorithms of the certificates presented by the peer. The `cnsa2` profile adds a constrained probe for ML-KEM-1024, ML-DSA-87, and AES-256-GCM/SHA-384. The probe uses the current cited Internet-Draft as a reference.
- **SSH** records the options in the server's initial key exchange proposal. It closes the socket before key exchange or login. For `cnsa2` assets it compares preferred key exchange, host key, and cipher options against the draft profile. Advertised algorithms can differ from what a particular client negotiates.
- **Source review** reports candidate algorithms and crypto libraries by file and line, without source snippets. It scans supported text files up to 1 MiB per file, 100,000 entries and 500 matches per root. It skips symlinks, hidden entries, common dependency and build directories, and files outside the supported text formats. Runtime configuration and dependency use must be confirmed with application owners.
- **Triage** puts observed classical public-key uses in `migration_needed`, candidate evidence and uncertain policy cases in `review_required`, and missing evidence in `unknown`. Notes distinguish immediate mitigation for DSA, deprecated Diffie-Hellman groups, and pairing-based cryptography; quick transition for elliptic curves smaller than 384 bits, including P-256 and Ed25519; and the later NIST schedule for RSA, P-384, and P-521. A `pqc_observed` row applies to one cryptographic use. It can appear alongside migration findings for the same asset. With work pending, immediate-mitigation algorithms, fixed roots of trust, high or critical systems, external exposure, long-lived confidentiality, and shared dependencies each raise priority. Missing inventory context appears as `needs_context` when no higher-priority signal applies.

The JSON keeps probe outcomes by address, including failures and unrun endpoints. A domain marked `partial` has some observations alongside gaps such as unreachable endpoints, incomplete certificate verification, or unreadable source files. The CSV provides filterable evidence rows. Reports are written to a new private directory and may contain internal names and paths. Keep them in your inventory system or other approved storage.

Coverage starts from the assets, hostnames, ports, and source roots supplied in the scope. Import infrastructure and application inventory from the relevant CMDB, cloud, DNS, Kubernetes, endpoint, software, and vendor systems to extend coverage. Import independent evidence for VPN/IPsec, QUIC, authenticated client paths, HSM/KMS, code signing, firmware, and hardware roots of trust. An observed domain has some evidence and can still have open gaps. The reports support triage and migration planning. Formal compliance also depends on system scope, protocol requirements, module and product validations, and applicable deadlines.

## Guidance

- [NSA December 2026 advisory announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [NSA technical advisory PP-26-4956](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
- [Joint ONCD, NSA, and CISA statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
- [CISA cryptographic inventory and migration guidance](https://www.cisa.gov/sites/default/files/2023-08/Quantum-Readiness%20-%20Migration%20to%20Post-Quantum%20Cryptography_508c.pdf)
- [USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/)
- [NIST Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions)
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
- [RFC 10024 TLS 1.3 hybrid key exchange groups](https://www.rfc-editor.org/rfc/rfc10024.html)
- [CNSA 2.0 TLS 1.3 profile Internet-Draft, revision 06](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-06)
- [CNSA 2.0 SSH profile Internet-Draft, revision 07](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-ssh-profile-07)
- [Executive Order 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/)
- [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf)

## Verify locally

```sh
python3 -m unittest discover -s tests -v
```
