import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from qday import cli, der  # noqa: E402
from qday.scanner import scan, scan_file  # noqa: E402

HAVE_OPENSSL = shutil.which("openssl") is not None
HAVE_SSHKEYGEN = shutil.which("ssh-keygen") is not None


def labels(findings):
    return [(f.line, f.group, f.label) for f in findings]


class Workdir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def write(self, name, content):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(content)
        return path


class CodeRules(Workdir):
    def one(self, name, content):
        return scan_file(self.write(name, content))

    def test_jwt_rs256(self):
        f = self.one("a.php", "$h = ['alg' => 'RS256'];\n")
        self.assertEqual(f[0].group, der.SIGNATURE)

    def test_hs256_is_fine(self):
        self.assertEqual(self.one("a.php", "$h = ['alg' => 'HS256'];\n"), [])

    def test_node_ecdh(self):
        f = self.one("a.js", "const e = crypto.createECDH('secp256k1');\n")
        self.assertEqual(f[0].group, der.EXCHANGE)

    def test_go_rsa(self):
        f = self.one("a.go", "k, _ := rsa.GenerateKey(rand.Reader, 2048)\n")
        self.assertEqual(f[0].rule, "go-keygen")

    def test_java_agreement(self):
        f = self.one("A.java", 'KeyAgreement ka = KeyAgreement.getInstance("ECDH");\n')
        self.assertEqual(f[0].group, der.EXCHANGE)

    def test_ssh_keygen_in_comment_still_counts(self):
        f = self.one("a.sh", "# ssh-keygen -t ecdsa -f key\n")
        self.assertEqual(len(f), 1)

    def test_plain_comment_skipped(self):
        self.assertEqual(self.one("a.py", "# we should replace RSA someday: rsa.generate_private_key\n"), [])

    def test_import_line_skipped(self):
        self.assertEqual(self.one("a.py", "from x.ed25519 import Ed25519PrivateKey\n"), [])

    def test_ignore_marker(self):
        self.assertEqual(self.one("a.js", "crypto.createECDH('x'); // qday: ignore\n"), [])

    def test_markdown_is_not_code(self):
        self.assertEqual(self.one("README.md", "We use createECDH here.\n"), [])

    def test_binary_not_scanned(self):
        path = os.path.join(self.tmp, "b.bin")
        with open(path, "wb") as fh:
            fh.write(b"\0\1\2createECDH")
        self.assertIsNone(scan_file(path))

    def test_plain_hash_is_clean(self):
        self.assertEqual(self.one("a.py", "import hashlib\nhashlib.sha256(b'x')\n"), [])


class Keys(Workdir):
    @unittest.skipUnless(HAVE_OPENSSL, "openssl missing")
    def run_ssl(self, *args):
        subprocess.run(["openssl", *args], check=True, cwd=self.tmp, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

    @unittest.skipUnless(HAVE_OPENSSL, "openssl missing")
    def test_rsa_private_key_traditional(self):
        self.run_ssl("genrsa", "-traditional", "-out", "k.pem", "2048")
        f = scan_file(os.path.join(self.tmp, "k.pem"))
        self.assertEqual(f[0].label, "RSA 2048 private key")

    @unittest.skipUnless(HAVE_OPENSSL, "openssl missing")
    def test_pkcs8_rsa_3072(self):
        self.run_ssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", "k.pem")
        f = scan_file(os.path.join(self.tmp, "k.pem"))
        self.assertEqual(f[0].label, "RSA 3072 private key")

    @unittest.skipUnless(HAVE_OPENSSL, "openssl missing")
    def test_ec_private_key_curve(self):
        self.run_ssl("ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "k.pem")
        f = scan_file(os.path.join(self.tmp, "k.pem"))
        self.assertEqual(f[0].label, "EC P-384 private key")

    @unittest.skipUnless(HAVE_OPENSSL, "openssl missing")
    def test_x25519_is_exchange(self):
        self.run_ssl("genpkey", "-algorithm", "X25519", "-out", "k.pem")
        f = scan_file(os.path.join(self.tmp, "k.pem"))
        self.assertEqual(f[0].group, der.EXCHANGE)

    @unittest.skipUnless(HAVE_OPENSSL, "openssl missing")
    def test_encrypted_key_is_reported_not_read(self):
        self.run_ssl("genpkey", "-algorithm", "RSA", "-aes256", "-pass", "pass:x", "-out", "k.pem")
        f = scan_file(os.path.join(self.tmp, "k.pem"))
        self.assertIn("encrypted", f[0].label)

    @unittest.skipUnless(HAVE_OPENSSL, "openssl missing")
    def test_certificate_and_der_certificate(self):
        self.run_ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                     "-keyout", "k.key", "-out", "c.pem", "-days", "30", "-subj", "/CN=unit.test")
        self.run_ssl("x509", "-in", "c.pem", "-outform", "der", "-out", "c.der")
        for name in ("c.pem", "c.der"):
            f = scan_file(os.path.join(self.tmp, name))
            self.assertIn("EC P-256 certificate (CN=unit.test", f[0].label, name)
            self.assertIn("ecdsa-with-SHA256", f[0].label)

    @unittest.skipUnless(HAVE_SSHKEYGEN, "ssh-keygen missing")
    def test_ssh_keys(self):
        for kind, bits, expect in (("rsa", "3072", "RSA 3072 SSH key"), ("ed25519", "256", "Ed25519 SSH key"),
                                   ("ecdsa", "384", "ECDSA P-384 SSH key")):
            path = os.path.join(self.tmp, "id_" + kind)
            subprocess.run(["ssh-keygen", "-q", "-t", kind, "-b", bits, "-N", "", "-f", path], check=True)
            pub = scan_file(path + ".pub")
            self.assertEqual(pub[0].label, expect)
            priv = scan_file(path)
            self.assertIn("SSH private key", priv[0].label)

    def test_garbage_pem_does_not_crash(self):
        path = self.write("x.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
        self.assertEqual(scan_file(path), [])


class Walk(Workdir):
    def test_skips_dependency_folders_unless_asked(self):
        self.write("node_modules/x/a.js", "crypto.createECDH('a')\n")
        self.write("src/b.js", "crypto.createECDH('a')\n")
        found, n = scan([self.tmp])
        self.assertEqual([f.path for f in found], [os.path.join("src", "b.js")])
        found, n = scan([self.tmp], deps=True)
        self.assertEqual(len(found), 2)

    def test_ignore_glob(self):
        self.write("gen/a.js", "crypto.createECDH('a')\n")
        found, _ = scan([self.tmp], ignore=["gen/*"])
        self.assertEqual(found, [])

    def test_ignore_folder_name(self):
        self.write("tests/a.js", "crypto.createECDH('a')\n")
        self.write("src/b.js", "crypto.createECDH('a')\n")
        for pattern in ("tests", "tests/"):
            found, _ = scan([self.tmp], ignore=[pattern])
            self.assertEqual([f.path for f in found], [os.path.join("src", "b.js")])

    def test_overlapping_paths_count_once(self):
        self.write("src/a.js", "crypto.createECDH('a')\n")
        found, n = scan([self.tmp, os.path.join(self.tmp, "src")])
        self.assertEqual(len(found), 1)
        self.assertEqual(n, 1)

    def test_demo_project(self):
        found, n = scan([os.path.join(ROOT, "examples", "demo")])
        self.assertEqual(len(found), 13)
        self.assertEqual(n, 8)
        self.assertEqual(sum(1 for f in found if f.group == der.EXCHANGE), 2)


class Cli(Workdir):
    def run_cli(self, *args):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        return subprocess.run([sys.executable, "-m", "qday", *args], capture_output=True, text=True,
                              env=env)

    def test_clean_folder(self):
        self.write("a.py", "print(1)\n")
        r = self.run_cli(self.tmp, "--fail")
        self.assertEqual(r.returncode, 0)
        self.assertIn("No quantum-breakable", r.stdout)

    def test_fail_flag(self):
        self.write("a.js", "crypto.createECDH('a')\n")
        self.assertEqual(self.run_cli(self.tmp).returncode, 0)
        self.assertEqual(self.run_cli(self.tmp, "--fail").returncode, 1)

    def test_json(self):
        self.write("a.js", "crypto.createECDH('a')\n")
        data = json.loads(self.run_cli(self.tmp, "--json").stdout)
        self.assertEqual(data["findings"][0]["rule"], "node-ecdh")
        self.assertEqual(data["scanned"], 1)

    def test_sarif(self):
        self.write("a.js", "crypto.createECDH('a')\n")
        log = json.loads(self.run_cli(self.tmp, "--sarif").stdout)
        self.assertEqual(log["version"], "2.1.0")
        result = log["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "node-ecdh")
        self.assertEqual(result["level"], "error")
        loc = result["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "a.js")
        self.assertEqual(loc["region"]["startLine"], 1)
        self.assertEqual([r["id"] for r in log["runs"][0]["tool"]["driver"]["rules"]], ["node-ecdh"])

    def test_sarif_clean_folder_has_no_results(self):
        self.write("a.py", "print(1)\n")
        log = json.loads(self.run_cli(self.tmp, "--sarif").stdout)
        self.assertEqual(log["runs"][0]["results"], [])

    def test_singular_summary(self):
        self.write("a.js", "crypto.createECDH('a')\n")
        self.assertIn("1 finding in 1 file (1 exchange). 1 file scanned.", self.run_cli(self.tmp).stdout)

    def test_missing_path(self):
        r = self.run_cli(os.path.join(self.tmp, "nope"))
        self.assertEqual(r.returncode, 2)

    def test_render_color_codes(self):
        self.write("a.js", "crypto.createECDH('a')\n")
        found, n = scan([self.tmp])
        self.assertIn("\033[", cli.render(found, n, True))
        self.assertNotIn("\033[", cli.render(found, n, False))


class RegressionTests(Workdir):
    def test_ignore_applies_to_file_root(self):
        path = self.write("a.js", "crypto.createECDH('a')\n")
        self.assertTrue(scan([path])[0])
        self.assertEqual(scan([path], ignore=["a.js"]), ([], 0))

    def test_import_followed_by_call_is_scanned(self):
        path = self.write(
            "a.py",
            "from cryptography.hazmat.primitives.asymmetric import rsa; rsa.generate_private_key(65537, 2048)\n")
        self.assertTrue(scan_file(path, path))
        plain = self.write("b.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n")
        self.assertFalse(scan_file(plain, plain))


if __name__ == "__main__":
    unittest.main()
