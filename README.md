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

For a quick external check, open [the GitHub Pages scanner](https://mahdihedhli.github.io/PQC-Scanner/). Publish the verification file shown on the page and run a check of one HTTPS hostname on port 443. Use the local workbench for internal services and broader inventory work.

## Try the demo

Requires **Python 3.10 or later** on macOS or Linux. The demo uses the standard library and needs no dependencies or credentials.

```sh
git clone https://github.com/MahdiHedhli/PQC-Scanner.git
cd PQC-Scanner
python3 -m pqc_inventory.workbench --demo
```

Open the URL printed in the terminal, usually [http://127.0.0.1:8765/](http://127.0.0.1:8765/). Select **Run simulated scan**, explore the evidence, or edit a task. Press **Ctrl+C** to close the demo.

## Run a live scan

Run these commands from the repository. Live TLS checks require **OpenSSL 3.5 or later**.

```sh
mkdir -m 700 .local
cp examples/scope.json .local/scope.json
cp examples/app.py .local/app.py
chmod 600 .local/scope.json
```

1. Edit `.local/scope.json` to list hosts, ports, and applications you’re authorized to assess. Replace or remove the sample source path.
2. Start the workbench with `python3 -m pqc_inventory.workbench`. Use `--source-base /path/to/approved/source` if your source roots are outside the scope file’s directory. Use `--openssl /path/to/openssl` to select an executable or `--ca-file /path/to/ca.pem` for a private CA bundle.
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

The enterprise profile uses NIST’s migration guidance. The CNSA 2.0 profile includes checks derived from published protocol drafts. A successful hybrid handshake applies to key establishment on that connection. Formal compliance requires independent assessment of the system and its applicable profile. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) · [NSA transition guidance](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/)

The workbench binds to loopback and runs only the scope supplied on disk. Scan and task records and the live access key live under `.local/`, or in the private directory selected with `--data`. Keep that directory out of source control. Run the workbench on the workstation where you review the results.

The workbench limits each run to 15 minutes. Start with a small scope and split large or slow inventories into separate runs. Save each completed inventory before changing the scope.

## Verify

```sh
python3 -m unittest discover -s tests -v
```

[Scanner reference](docs/scanner.md) · [Source code license](LICENSE)

Marvin brand artwork © DON’T PANIC // Threat Research. Included by permission for this project.
