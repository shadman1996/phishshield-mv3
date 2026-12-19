import unittest

import tls_audit as ta


class TestTLSAudit(unittest.TestCase):
    def test_modern_tls13_scores_a_plus(self):
        rep = ta.evaluate_tls_metadata(
            host="secure.example",
            protocol="TLSv1.3",
            cipher_name="TLS_AES_256_GCM_SHA384",
            days_until_expiry=180,
            hostname_matches=True,
            trusted_chain=True,
        )
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A+")

    def test_deprecated_tls_weak_cipher_expired_and_mismatch(self):
        rep = ta.evaluate_tls_metadata(
            host="legacy.example",
            protocol="TLSv1.0",
            cipher_name="RC4-MD5",
            days_until_expiry=-5,
            hostname_matches=False,
            trusted_chain=False,
        )
        self.assertEqual(rep.score, 0)
        self.assertEqual(rep.grade, "F")
        self.assertTrue(all(f.status == "FAIL" for f in rep.findings))

    def test_expiring_soon_flags_warning(self):
        rep = ta.evaluate_tls_metadata(
            host="soon.example",
            protocol="TLSv1.2",
            cipher_name="ECDHE-RSA-AES128-GCM-SHA256",
            days_until_expiry=20,
        )
        expiry = next(f for f in rep.findings if f.check == "EXPIRY")
        self.assertEqual(expiry.status, "WARN")


if __name__ == "__main__":
    unittest.main()
