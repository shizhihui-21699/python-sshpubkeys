"""Tests for tiered key policies, the deprecated strict= keyword and
line-by-line AuthorizedKeysFile auditing."""

import unittest
import warnings
from io import StringIO

from sshpubkeys import AuthorizedKeysFile, KeyPolicy, RejectedLine, SSHKey
from sshpubkeys.exceptions import (
    InvalidKeyError, KeyTypeDisallowedError, TooShortKeyError, UnknownOptionNameError,
)

from .valid_keys import keys as valid_keys

DSA_1024 = valid_keys[0][0]
ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEGODBKRjsFB/1v3pDRGpA6xR+QpOJg9vat0brlbUNDD"
RSA_1024 = (
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDmgnS865RDzrHTgm5wloMaKPxn1/5Zn0hqMIkoE5NTZEUSD8vwq8+a3QpSLAKo+"
    "V48ueokbWLwssWBkPjsnkRFS5C0zPXZdgnCOegbfmVgsXL+IqfAJ7byxmVy6uskQ6bTgVFQrTrHHVi7Jd+EQJVdAVcqvdVWYIA1ZziG8BYTsQ=="
    " test-rsa-1024"
)
RSA_2048 = (
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDCj2WrK47qlSDaHL7g53+/Z9I3Of5aJ/RtClXRmtx8bUDLaIc342Yc2OxpucY1+UC8biU8+9BL"
    "1Y3nuOBfELcuaCVNp8KBxFa6v9HNyLbO+qa1uPTCHa2zfE8Hl+15ygIXaB/FFgTOvtmlCYVO35wNc81vg3ePVqhmEV9rewLH3dFzvTn6z/+HYn/"
    "g6ki4iotmyF4uuZlFHIK7jxyYZAFID20yKUCtNlJ8u/CYFlV7N9CaexbJyhD335wrFRX7pGhPCJ7VnF3imhrvSwOwQqZ3PjmcpWj01jh2xCDwS"
    "/LPNNtYOuyn10WkjCWAdKyPdyC61kMSFJMcd/blaer869s5 test-rsa-2048"
)


class TestKeyPolicies(unittest.TestCase):
    def test_default_policy_rejects_dsa(self):
        ssh_key = SSHKey(DSA_1024, policy=KeyPolicy.DEFAULT)
        self.assertRaises(KeyTypeDisallowedError, ssh_key.parse)

    def test_default_policy_rejects_rsa_1024(self):
        ssh_key = SSHKey(RSA_1024)
        self.assertRaises(TooShortKeyError, ssh_key.parse)

    def test_default_policy_accepts_rsa_2048(self):
        ssh_key = SSHKey(RSA_2048)
        ssh_key.parse()
        self.assertEqual(ssh_key.bits, 2048)

    def test_default_policy_accepts_ed25519(self):
        ssh_key = SSHKey(ED25519)
        ssh_key.parse()
        self.assertEqual(ssh_key.bits, 256)

    def test_compatibility_policy_accepts_dsa_1024(self):
        ssh_key = SSHKey(DSA_1024, policy="compatibility")
        ssh_key.parse()
        self.assertEqual(ssh_key.bits, 1024)

    def test_compatibility_policy_rejects_rsa_1024_boundary(self):
        # 1024-bit RSA is the minimum in compatibility mode, so it parses.
        ssh_key = SSHKey(RSA_1024, policy="compatibility")
        ssh_key.parse()
        self.assertEqual(ssh_key.bits, 1024)

    def test_loose_policy_accepts_dsa_and_short_rsa(self):
        dsa_key = SSHKey(DSA_1024, policy="loose")
        dsa_key.parse()
        rsa_key = SSHKey(RSA_1024, policy="loose")
        rsa_key.parse()
        self.assertEqual(dsa_key.bits, 1024)
        self.assertEqual(rsa_key.bits, 1024)

    def test_unknown_policy_raises(self):
        self.assertRaises(ValueError, SSHKey, RSA_2048, policy="paranoid")

    def test_policy_instance_accepted(self):
        ssh_key = SSHKey(ED25519, policy=KeyPolicy("custom", 2048, 16384, None, None, True))
        ssh_key.parse()
        self.assertTrue(ssh_key.policy.dsa_disallowed)


class TestDeprecatedStrictKeyword(unittest.TestCase):
    def test_strict_true_emits_deprecation_warning_and_matches_compatibility(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            ssh_key = SSHKey(DSA_1024, strict=True)
            ssh_key.parse()
        self.assertEqual(ssh_key.bits, 1024)
        self.assertTrue(any(item.category is DeprecationWarning for item in caught))
        self.assertEqual(ssh_key.policy.name, KeyPolicy.COMPATIBILITY)

    def test_strict_false_emits_deprecation_warning_and_matches_loose(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            ssh_key = SSHKey(RSA_1024, strict=False)
            ssh_key.parse()
        self.assertEqual(ssh_key.bits, 1024)
        self.assertTrue(any(item.category is DeprecationWarning for item in caught))
        self.assertEqual(ssh_key.policy.name, KeyPolicy.LOOSE)

    def test_strict_true_still_rejects_unknown_option_names(self):
        # Legacy strict behavior: unknown option names are refused.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ssh_key = SSHKey("bogus-option " + ED25519, strict=True)
        self.assertRaises(UnknownOptionNameError, ssh_key.parse)

    def test_loose_policy_allows_unknown_option_names(self):
        ssh_key = SSHKey("bogus-option " + ED25519, policy="loose")
        ssh_key.parse()
        self.assertIn("bogus-option", ssh_key.options)

    def test_strict_and_policy_together_raises(self):
        self.assertRaises(ValueError, SSHKey, ED25519, strict=True, policy="default")


class TestAuthorizedKeysFileAudit(unittest.TestCase):
    def test_rejected_lines_do_not_fail_whole_file(self):
        contents = "\n".join([
            "# header comment",
            DSA_1024,
            "",
            RSA_2048 + " host1",
            "asdf",
            RSA_1024,
        ]) + "\n"
        key_file = AuthorizedKeysFile(StringIO(contents))
        self.assertEqual(len(key_file.keys), 1)
        self.assertEqual(key_file.keys[0].bits, 2048)
        self.assertEqual(len(key_file.rejected_lines), 3)
        self.assertIsInstance(key_file.rejected_lines[0], RejectedLine)
        # 1-indexed line numbers in the original file.
        self.assertEqual([item.line_number for item in key_file.rejected_lines], [2, 5, 6])
        reasons = {item.line_number: item.reason for item in key_file.rejected_lines}
        self.assertTrue(reasons[2])
        self.assertTrue(reasons[5])
        self.assertTrue(reasons[6])
        self.assertEqual(key_file.comment_lines, {1: "# header comment\n"})
        self.assertEqual(key_file.empty_lines, {3: "\n"})

    def test_legacy_strict_mode_still_raises(self):
        contents = DSA_1024 + "\nthis-line-is-not-a-key-at-all\n" + RSA_2048 + "\n"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            self.assertRaises(InvalidKeyError, AuthorizedKeysFile, StringIO(contents), strict=True)

    def test_compatibility_policy_accepts_legacy_strict_contents(self):
        contents = DSA_1024 + "\n" + RSA_1024 + "\n"
        key_file = AuthorizedKeysFile(StringIO(contents), policy="compatibility")
        self.assertEqual(len(key_file.keys), 2)
        self.assertEqual(key_file.rejected_lines, [])

    def test_options_lines_are_kept_with_reason(self):
        contents = "no-pty,no-port-forwarding " + DSA_1024 + "\n"
        key_file = AuthorizedKeysFile(StringIO(contents))
        self.assertEqual(key_file.keys, [])
        self.assertEqual(len(key_file.rejected_lines), 1)
        rejected = key_file.rejected_lines[0]
        self.assertEqual(rejected.line_number, 1)
        self.assertIsInstance(rejected.error, KeyTypeDisallowedError)
        self.assertTrue(rejected.raw_line.startswith("no-pty"))
