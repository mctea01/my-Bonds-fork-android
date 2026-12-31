import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().with_name("GenerateApplicationKey.java")
GENERATED = "source/diw/wallet/app/BuiltInTwdiwApplicationKey.kt"
PRIVATE = "DIW_TWDIW_APP_PRIVATE_KEY"
PUBLIC = "DIW_TWDIW_APP_PUBLIC_KEY"


class ApplicationKeyBuildTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        subprocess.run(["javac", "-d", str(cls.root), str(SOURCE)], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.working = tempfile.TemporaryDirectory()
        self.addCleanup(self.working.cleanup)
        self.path = Path(self.working.name)

    def invoke(self, path, values=None):
        env = dict(os.environ)
        env.pop(PRIVATE, None)
        env.pop(PUBLIC, None)
        env.update(values or {})
        return subprocess.run(["java", "-cp", str(self.root), "GenerateApplicationKey", str(path / "source")],
                              capture_output=True, text=True, env=env)

    def source(self, path):
        return (path / GENERATED).read_text()

    def p256_pair(self):
        private = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                                 capture_output=True, check=True).stdout
        public = subprocess.run(["openssl", "pkey", "-pubout"], input=private, capture_output=True, check=True).stdout
        return private.decode(), public.decode()

    @staticmethod
    def der_base64(pem):
        return "".join(line for line in pem.splitlines() if "-----" not in line)

    def test_blank_values_emit_an_empty_none_key_reused_by_apk_and_aab(self):
        first = self.invoke(self.path, {PRIVATE: "  ", PUBLIC: ""})
        self.assertEqual(0, first.returncode, first.stderr)
        source = self.path / GENERATED
        text = source.read_text()
        self.assertIn('source = "none"', text)
        self.assertIn('publicKeySpkiBase64 = ""', text)
        self.assertIn('privateKeyPkcs8Base64 = ""', text)
        self.assertIn("none", first.stdout)
        self.assertEqual([], list(self.path.rglob("generated-key.properties")))
        before = source.read_bytes()
        modified = source.stat().st_mtime_ns
        second = self.invoke(self.path)
        self.assertEqual(0, second.returncode, second.stderr)
        self.assertEqual(before, source.read_bytes())
        self.assertEqual(modified, source.stat().st_mtime_ns)
        if os.name != "nt":
            self.assertEqual(0o600, source.stat().st_mode & 0o777)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_supplied_pem_pair_is_validated_and_imported(self):
        private, public = self.p256_pair()
        result = self.invoke(self.path, {PRIVATE: private, PUBLIC: public})
        self.assertEqual(0, result.returncode, result.stderr)
        text = self.source(self.path)
        self.assertIn('source = "provided"', text)
        self.assertNotIn('publicKeySpkiBase64 = ""', text)
        self.assertNotIn('privateKeyPkcs8Base64 = ""', text)
        self.assertIn("provided", result.stdout)
        self.assertIn("keyId=", result.stdout)
        self.assertNotIn(self.der_base64(private), result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_supplied_base64_der_pair_is_validated_and_imported(self):
        private, public = self.p256_pair()
        values = {PRIVATE: self.der_base64(private), PUBLIC: self.der_base64(public)}
        result = self.invoke(self.path, values)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('source = "provided"', self.source(self.path))

    def test_partial_secret_does_not_silently_generate_a_replacement(self):
        secret = "LOCAL_TEST_SECRET_MUST_NOT_BE_LOGGED"
        result = self.invoke(self.path, {PRIVATE: secret})
        self.assertNotEqual(0, result.returncode)
        self.assertIn("must be supplied together", result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertFalse((self.path / GENERATED).exists())

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_mismatched_pair_is_rejected(self):
        first_private, _ = self.p256_pair()
        _, second_public = self.p256_pair()
        result = self.invoke(self.path, {PRIVATE: first_private, PUBLIC: second_public})
        self.assertNotEqual(0, result.returncode)
        self.assertNotIn(self.der_base64(first_private), result.stdout + result.stderr)
        self.assertFalse((self.path / GENERATED).exists())

    def test_invalid_keys_do_not_appear_in_errors(self):
        secret = "INVALID_PRIVATE_MATERIAL_123456"
        result = self.invoke(self.path, {PRIVATE: secret, PUBLIC: "invalid-public"})
        self.assertNotEqual(0, result.returncode)
        self.assertNotIn(secret, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_wrong_curve_is_rejected(self):
        private = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
                                 capture_output=True, check=True).stdout
        public = subprocess.run(["openssl", "pkey", "-pubout"], input=private, capture_output=True, check=True).stdout
        result = self.invoke(self.path, {PRIVATE: private.decode(), PUBLIC: public.decode()})
        self.assertNotEqual(0, result.returncode)
        self.assertIn("P-256", result.stderr)


if __name__ == "__main__":
    unittest.main()
