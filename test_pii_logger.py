import unittest
from pii_logger import PiiLogger, AuditLevel, ConsentRequiredError


class TestPiiLogger(unittest.TestCase):
    def setUp(self):
        self.logger = PiiLogger()
        self.logger.clear_logs()

    def test_minimal_redaction_and_consent(self):
        # default level is MINIMAL
        user = "user123"
        with self.assertRaises(ConsentRequiredError):
            self.logger.log(user, "Contact me at daniel@example.com")

        self.logger.require_consent(user)
        ok = self.logger.log(user, "Contact me at daniel@example.com")
        self.assertTrue(ok)
        logs = self.logger.get_logs()
        self.assertEqual(len(logs), 1)
        entry = logs[0]
        self.assertIn("[REDACTED:EMAIL]", entry.message)
        self.assertEqual(entry.pii_count, 1)

    def test_phone_and_gps_redaction(self):
        self.logger.set_audit_level(AuditLevel.MINIMAL)
        self.logger.require_consent("u")
        msg = "Call +1 (555) 123-4567 or meet at 37.7749,-122.4194"
        self.logger.log("u", msg)
        entry = self.logger.get_logs()[-1]
        self.assertIn("[REDACTED:PHONE]", entry.message)
        self.assertIn("[REDACTED:GPS]", entry.message)
        self.assertEqual(entry.pii_count, 2)

    def test_diag_hashing(self):
        self.logger.set_audit_level(AuditLevel.DIAG)
        self.logger.require_consent("u2")
        self.logger.log("u2", "Email bob@domain.test and name John Doe")
        entry = self.logger.get_logs()[-1]
        # DIAG should include pii_hashes metadata and redaction
        self.assertIn("pii_hashes", entry.metadata)
        self.assertIn("[REDACTED:EMAIL]", entry.message)
        self.assertIn("[REDACTED:NAME]", entry.message)

    def test_none_level_suppresses_logs(self):
        self.logger.set_audit_level(AuditLevel.NONE)
        # even with consent, nothing should be logged
        self.logger.require_consent("a")
        ok = self.logger.log("a", "daniel@example.com")
        self.assertFalse(ok)
        self.assertEqual(len(self.logger.get_logs()), 0)

    def test_name_false_positive_mitigation(self):
        self.logger.require_consent("x")
        # Sentence with capitalized words that are not names
        self.logger.log("x", "This Year 2020 Was Hard. The State of Texas is large.")
        entry = self.logger.get_logs()[-1]
        # Should not over-redact common capitalized words; no NAME redaction expected
        self.assertNotIn("[REDACTED:NAME]", entry.message)


if __name__ == "__main__":
    unittest.main()
