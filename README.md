# qday

qday lists every place in a folder that uses public-key cryptography (RSA, elliptic curves, Diffie-Hellman, DSA), the kind a large quantum computer would break.

In late October 2026 NIST released its migration roadmap (IR 8547): quantum-vulnerable public-key cryptography is to be deprecated after 2030 and disallowed after 2035. Before you can migrate anything you have to know where it lives, and in a real project it is scattered: a JWT algorithm string in one service, an `ssh-keygen -t rsa` in a setup script, a certificate in a forgotten `certs/` folder, a PHP `openssl_sign` call from years ago. Grepping for "RSA" misses most of it.

![qday running on the demo project](docs/demo.gif)

![The report, as a still image](docs/capture.png)

## Install and try it

You need Python 3.9 or newer. There are no dependencies and no account.

```
pip install git+https://github.com/MikeFTV/qday
qday .
```

To see the output above without scanning your own code, clone the repository and run `qday examples/demo`.

## Step by step

The folder `examples/demo` holds eight small files in four languages, a certificate and an SSH key file. Running the tool on it prints:

```
KEY EXCHANGE AND ENCRYPTION  traffic recorded today can be read later
  server/app.js:4               Node key agreement
  src/crypto_utils.py:9         Python key agreement

KEYS AND CERTIFICATES  public-key material, usable for either
  auth/token.php:4              PHP OpenSSL key generation
  certs/api.example.test.pem:1  RSA 2048 certificate (CN=api.example.test, expires 2031-12-01, signed with sha256WithRSA)
  certs/signing.pub:1           EC P-256 public key
  scripts/setup.sh:3            openssl key generation
  server/app.js:8               Node key pair generation

SIGNATURES  forgeable once the algorithm breaks
  auth/token.php:3              asymmetric JWT algorithm
  auth/token.php:5              PHP OpenSSL signature
  deploy/authorized_keys:1      RSA 2048 SSH key
  deploy/authorized_keys:2      Ed25519 SSH key
  scripts/setup.sh:2            ssh-keygen key type
  src/crypto_utils.py:12        Python Ed25519 signature

13 findings in 7 files (2 exchange, 5 keys, 6 signatures). 8 files scanned.
```

Findings come in three groups. Key exchange and encryption comes first because an attacker can record that traffic today and decrypt it once the hardware exists. Signatures matter later: they only become forgeable when the algorithm actually breaks. Keys and certificates are listed with what could be read from them, such as the RSA size, the curve, the expiry date and the signature algorithm.

Useful options:

```
qday src/ deploy/            scan several paths
qday . --json                machine-readable output
qday . --sarif > qday.sarif  SARIF 2.1.0 log, for GitHub code scanning
qday . --fail                exit with status 1 if anything is found (for CI)
qday . --ignore "tests/*"    skip files matching a pattern, repeatable
qday . --deps                also look inside node_modules, vendor, .venv
```

`--ignore` also skips whole folders: `--ignore tests` or `--ignore "docs/*"`.

To upload the report to the Security tab of a GitHub repository:

```yaml
- run: pip install git+https://github.com/MikeFTV/qday && qday . --sarif > qday.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: qday.sarif }
```

To silence one line you have reviewed, put `qday: ignore` in a comment on that line.

## How it works

```
 folder ──> skip node_modules, .git, binaries, files over 1 MB
              │
              ├─ source files ──> regex rules per language ─────┐
              │                                                  │
              └─ PEM, .pub, authorized_keys ──> decode the DER   ├──> findings
                 bytes by hand (size, curve, expiry)  ───────────┘    grouped, sorted
```

Source files are checked against a list of patterns for PHP, Node, Python, Go, Java, shell scripts and JWT algorithm names. Key and certificate files are decoded for real, with a small ASN.1 reader written for this tool, so the report says "RSA 2048" and not just "a key".

## Limits

It is a pattern search. It cannot see what a library does internally, so a call such as `tls.connect()` that picks RSA or ECDHE on its own will not show up. It does not look at live servers or network traffic. Languages other than the ones above are only covered through their key and certificate files. Ed25519 is listed even though it is a modern curve, because Shor's algorithm breaks it just as it breaks RSA. Markdown and text files are only checked for key blocks and SSH public keys, so a tutorial that mentions RSA in prose will not be flagged.

Other tools exist for the same job, for example [michaelwinczuk/post-quantum-scanner](https://github.com/michaelwinczuk/post-quantum-scanner) in Rust and [VYefimenko/pqscan](https://github.com/VYefimenko/pqscan). This one stays small and has no dependencies.

## Tests

```
python -m unittest discover -s tests -v
```

The same command runs in GitHub Actions on Python 3.9, 3.11 and 3.13, followed by an install and a run on the demo project.

## License

MIT
