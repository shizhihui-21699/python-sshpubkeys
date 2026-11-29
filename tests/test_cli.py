"""Tests for the sshpubkeys-audit command line interface."""

import contextlib
import io
import os
import tempfile
import unittest

from sshpubkeys.cli import audit_file, main

from .test_key_policies import DSA_1024, ED25519, RSA_1024, RSA_2048


class TestAuditCli(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.mkdtemp()
        self.input_path = os.path.join(self.tempdir, "authorized_keys")
        self.output_path = os.path.join(self.tempdir, "authorized_keys.clean")

    def _write_input(self, content):
        with open(self.input_path, "w", encoding="utf-8") as file_obj:
            file_obj.write(content)

    def _quiet_main(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()):
            return main(list(argv))

    def test_audit_keeps_only_compliant_lines_and_preserves_rest(self):
        content = (
            "# managed by ops\n"
            "\n"
            + "no-pty,no-port-forwarding " + DSA_1024 + " old-host\n"
            + RSA_2048 + " good-host\n"
            + "garbage-line-not-a-key\n"
            + RSA_1024 + " short-host\n"
            + "# trailing comment\n"
        )
        self._write_input(content)
        exit_code = self._quiet_main(self.input_path, self.output_path)
        self.assertEqual(exit_code, 1)
        with open(self.output_path, encoding="utf-8") as file_obj:
            output = file_obj.readlines()
        self.assertEqual(output, [
            "# managed by ops\n",
            "\n",
            RSA_2048 + " good-host\n",
            "# trailing comment\n",
        ])
        # The original file is untouched.
        with open(self.input_path, encoding="utf-8") as file_obj:
            self.assertEqual(file_obj.read(), content)

    def test_all_compliant_returns_zero(self):
        self._write_input(ED25519 + " host\n" + RSA_2048 + " host2\n")
        with contextlib.redirect_stdout(io.StringIO()):
            exit_code = audit_file(self.input_path, self.output_path, "default")
        self.assertEqual(exit_code, 0)
        with open(self.output_path, encoding="utf-8") as file_obj:
            self.assertEqual(len(file_obj.readlines()), 2)

    def test_compatibility_policy_accepts_dsa_and_rsa_1024(self):
        self._write_input(DSA_1024 + "\n" + RSA_1024 + "\n")
        exit_code = self._quiet_main(self.input_path, self.output_path, "--policy", "compatibility")
        self.assertEqual(exit_code, 0)
        with open(self.output_path, encoding="utf-8") as file_obj:
            self.assertEqual(len(file_obj.readlines()), 2)

    def test_refuses_to_overwrite_without_force(self):
        self._write_input(DSA_1024 + "\n")
        with open(self.output_path, "w", encoding="utf-8") as file_obj:
            file_obj.write("existing\n")
        exit_code = self._quiet_main(self.input_path, self.output_path)
        self.assertEqual(exit_code, 2)
        with open(self.output_path, encoding="utf-8") as file_obj:
            self.assertEqual(file_obj.read(), "existing\n")
        exit_code = self._quiet_main(self.input_path, self.output_path, "--force")
        self.assertEqual(exit_code, 1)

    def test_input_and_output_same_path_refused(self):
        self._write_input(DSA_1024 + "\n")
        exit_code = self._quiet_main(self.input_path, self.input_path)
        self.assertEqual(exit_code, 2)
        with open(self.input_path, encoding="utf-8") as file_obj:
            self.assertEqual(file_obj.read(), DSA_1024 + "\n")

    def test_missing_input_file(self):
        exit_code = self._quiet_main(os.path.join(self.tempdir, "nope"), self.output_path)
        self.assertEqual(exit_code, 2)
        self.assertFalse(os.path.exists(self.output_path))

    def test_report_contains_line_numbers_and_reasons(self):
        self._write_input(DSA_1024 + "\n" + RSA_1024 + "\n")
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = main([self.input_path, self.output_path])
        self.assertEqual(exit_code, 1)
        report = stdout.getvalue()
        self.assertIn("line 1", report)
        self.assertIn("line 2", report)
        self.assertIn("KeyTypeDisallowedError", report)
        self.assertIn("TooShortKeyError", report)
        self.assertIn("wrote " + self.output_path, report)
