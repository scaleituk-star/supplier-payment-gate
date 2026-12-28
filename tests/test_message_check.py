import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import message_check  # noqa: E402
import payment_gate as gate  # noqa: E402


def make_register():
    register = gate.new_register(salt="test-salt")
    gate.register_add(register, "Acme Supplies Ltd", "08-99-99", "66374958",
                      domains=["acme.example.co.uk"],
                      phone="020 7946 0958", verified_by="Test Operator")
    return register


class TestMessageCheck(unittest.TestCase):
    def setUp(self):
        self.register = make_register()

    def check(self, text, supplier="Acme Supplies Ltd", headers=None):
        return message_check.check_message(text, self.register, supplier,
                                           headers)

    def test_whatsapp_impersonation_blocks(self):
        result = self.check(message_check.DEMO_MESSAGES[0][1])
        self.assertEqual(result["verdict"], "DO-NOT-PAY")
        joined = " ".join(result["blocks"])
        self.assertIn("secrecy", joined)
        self.assertIn("not the pre-held number", joined)

    def test_lookalike_sender_blocks(self):
        result = self.check(message_check.DEMO_MESSAGES[1][1])
        self.assertEqual(result["verdict"], "DO-NOT-PAY")
        self.assertIn("lookalike", " ".join(result["blocks"]))

    def test_unchanged_details_no_change_never_pay(self):
        result = self.check(message_check.DEMO_MESSAGES[2][1])
        self.assertEqual(result["verdict"], "NO-CHANGE-DETECTED")
        self.assertNotEqual(result["verdict"], "PAY")
        self.assertIn("Still run the normal", result["next_step"])

    def test_plain_change_holds_with_script_and_cop(self):
        result = self.check(
            "From: accounts@acme.example.co.uk\n\nOur bank details have "
            "changed. Sort code 10-79-99 account 88837491, invoice "
            "INV-9, £10.00.")
        self.assertEqual(result["verdict"], "HOLD")
        self.assertTrue(result["callback_script"])
        self.assertTrue(result["cop_checklist"])

    def test_reply_to_mismatch_blocks(self):
        result = self.check(
            "Invoice INV-9 £10.00, details unchanged.",
            headers="From: a@acme.example.co.uk\n"
                    "Reply-To: b@elsewhere.example.com\n")
        self.assertEqual(result["verdict"], "DO-NOT-PAY")

    def test_unknown_supplier_holds(self):
        result = self.check("Invoice INV-1 £5.00", supplier="Nobody Ltd")
        self.assertEqual(result["verdict"], "HOLD")

    def test_no_register_change_still_holds(self):
        result = message_check.check_message(
            "New bank details: sort code 10-79-99 account 88837491")
        self.assertEqual(result["verdict"], "HOLD")

    def test_full_account_and_phone_never_in_output(self):
        result = self.check(message_check.DEMO_MESSAGES[0][1])
        blob = json.dumps(result)
        self.assertNotIn("88837491", blob)
        self.assertNotIn("07700900123", blob)
        self.assertNotIn("900123", blob.replace("****0123", ""))

    def test_sort_code_masked_in_json_output(self):
        result = self.check(message_check.DEMO_MESSAGES[0][1])
        blob = json.dumps(result)
        self.assertNotIn("107999", blob)
        self.assertNotIn("10-79-99", blob)
        self.assertNotIn("sort_code\"", blob.replace("sort_code_masked", ""))
        self.assertEqual(result["facts"]["sort_code_masked"], "**-**-99")

    def test_bank_details_without_register_hold(self):
        result = message_check.check_message(
            "Invoice INV-1001 for \u00a3480.00. Payment details unchanged: "
            "sort code 08-99-99 account 66374958. Thank you.")
        self.assertEqual(result["verdict"], "HOLD")
        self.assertIn("cannot be compared", " ".join(result["holds"]))

    def test_malformed_account_blocks(self):
        result = self.check(
            "New bank details sort code 10-79-99 account 123")
        self.assertIn(result["verdict"], ("HOLD", "DO-NOT-PAY"))

    def test_contiguous_and_spaced_sort_and_account_parse(self):
        variants = [
            "sort code 107999 account 88837491",
            "sort code is 10 79 99, account number is 8883 7491",
            "Sort: 1 0 7 9 9 9 Account: 8 8 8 3 7 4 9 1",
            "107999 88837491",
            "107999 8883 7491",
            "10-79-99 88 83 74 91",
            "sort code 10-79-99 8883 7491",
            "sort-code 107999 account-number 88837491",
            "sort-code: 10-79-99 account-number: 8883 7491",
            "SC: 107999 AC: 88837491",
            "SC 10-79-99 AC 8883 7491",
            "s/c 107999 a/c 88837491",
            "Please use SC 107999 and AC 88837491",
        ]
        for text in variants:
            with self.subTest(text=text):
                facts = message_check.extract(text)
                self.assertEqual(facts["sort_code"], "107999")
                self.assertEqual(facts["account"], "88837491")
                result = self.check(text)
                self.assertEqual(result["verdict"], "HOLD")
                self.assertEqual(result["facts"]["account_masked"],
                                 "****7491")
                self.assertNotIn("88837491", json.dumps(result))
                self.assertNotIn("107999", json.dumps(result))

    def test_spaced_unchanged_details_still_no_change(self):
        result = self.check(
            "Invoice INV-1001 £480.00, details unchanged: "
            "sort code 089999 account 6637 4958")
        self.assertEqual(result["verdict"], "NO-CHANGE-DETECTED")

    def test_hyphen_and_abbreviated_unchanged_details_no_change(self):
        for text in ("sort-code 089999 account-number 66374958",
                     "SC 089999 AC 66374958"):
            with self.subTest(text=text):
                result = self.check(text)
                self.assertEqual(result["verdict"], "NO-CHANGE-DETECTED")

    def test_partial_bank_instruction_holds_without_register(self):
        partials = [
            "pay to account 8883 7491",
            "new sort code 107999",
            "sort code 10 79 99",
            "account number 88 83 74 91",
            "Please pay into our bank account, invoice INV-1",
            "bank details: to follow",
            "account 88837491111",
            "SC: 123 AC: 456",
            "sort-code: pending account-number: pending",
            "SC: pending AC: pending",
            "SC and AC to follow",
            "sort-code and account-number to follow",
        ]
        for text in partials:
            with self.subTest(text=text):
                result = message_check.check_message(text)
                self.assertEqual(result["verdict"], "HOLD")
                blob = json.dumps(result)
                self.assertNotIn("88837491", blob)
                self.assertNotIn("107999", blob)

    def test_partial_details_hold_with_register_no_change_claim(self):
        result = self.check("account 8883 7491")
        self.assertEqual(result["verdict"], "HOLD")
        self.assertIn("partial bank details", " ".join(result["holds"]))

    def test_digit_sequences_scrubbed_from_all_echoed_fields(self):
        result = self.check(
            "From: a@88837491.example.co.uk\n"
            "Invoice INV-88837491 for £88837491.00, sort code 107999 "
            "account 8883 7491, see https://88837491.example.com/x "
            "or call 07700 900123",
            supplier="Acme 88837491 Ltd")
        blob = json.dumps(result)
        self.assertNotIn("88837491", blob)
        self.assertNotIn("8883 7491", blob)
        self.assertNotIn("107999", blob)
        self.assertNotIn("07700900123", blob)
        self.assertIn("[digits redacted]", blob)
        # Dots and slashes are digit separators too, in domains and
        # every other echoed field.
        dotted = self.check(
            "From: a@1234.5678.example.co.uk\n"
            "Invoice INV-12345678 for £12345678.00, see "
            "https://1234.5678.example.com/x")
        slashed = self.check("Invoice INV-1 £5.00",
                             supplier="Acme 1234/5678 Ltd")
        dotted_blob = json.dumps(dotted) + json.dumps(slashed)
        self.assertNotIn("1234.5678", dotted_blob)
        self.assertNotIn("1234/5678", dotted_blob)
        self.assertNotIn("12345678", dotted_blob)
        self.assertIn("[digits redacted].example.co.uk", dotted_blob)
        self.assertIn("[digits redacted].example.com", dotted_blob)
        # Ordinary short references and amounts still echo.
        plain = self.check(message_check.DEMO_MESSAGES[2][1])
        self.assertIn("INV-1001", json.dumps(plain))
        self.assertIn("480.00", json.dumps(plain))

    def test_bank_digits_not_mistaken_for_callback_phone(self):
        result = self.check("10-79-99 88 83 74 91")
        self.assertEqual(result["verdict"], "HOLD")
        self.assertNotIn("callback number", " ".join(result["blocks"]))

    def test_cli_demo_and_stdin_exit_codes(self):
        demo = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "payment_gate.py"),
             "check-message", "--demo"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(demo.returncode, 0, demo.stderr)
        self.assertIn("DO-NOT-PAY", demo.stdout)
        self.assertIn("NO-CHANGE-DETECTED", demo.stdout)
        held = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "payment_gate.py"),
             "check-message"],
            input="Urgent new bank details sort code 10-79-99 "
                  "account 88837491",
            capture_output=True, text=True, timeout=30)
        self.assertEqual(held.returncode, 4, held.stderr)
        self.assertIn("HOLD", held.stdout)

    def test_multiple_distinct_bank_details_never_clear(self):
        cases = [
            "sort code 08-99-99 account 66374958. New sort code 10-79-99 account 88837491",
            "sort code 08-99-99 account 66374958 alternative account 88837491",
            "sort code 08-99-99 account 66374958 second sort code 10-79-99",
            "107999 / 88837491",
            "107999: 88837491",
            "107999\n88837491",
            "Remittance account has been replaced, remit funds to 107999 / 88837491",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.assertIn(self.check(text)["verdict"], ("HOLD", "DO-NOT-PAY"))

    def test_supplied_callback_phone_formats_block(self):
        for phone in ("+44 (0)7700 900123", "07700.900.123", "+44 7700.900.123"):
            with self.subTest(phone=phone):
                result = self.check(
                    "sort code 08-99-99 account 66374958 call " + phone)
                self.assertEqual(result["verdict"], "DO-NOT-PAY")

    def test_dotted_bank_pair_parses_and_holds_or_matches(self):
        changed = [
            "sort code 10.79.99 account 8883.7491",
            "10.79.99 8883.7491",
            "107999.88837491",
            "10.79.99.8883.7491",
        ]
        for text in changed:
            with self.subTest(text=text):
                facts = message_check.extract(text)
                self.assertEqual(facts["sort_code"], "107999")
                self.assertEqual(facts["account"], "88837491")
                self.assertEqual(self.check(text)["verdict"], "HOLD")
        unchanged = self.check("08.99.99 6637.4958")
        self.assertEqual(unchanged["verdict"], "NO-CHANGE-DETECTED")

    def test_iban_always_holds_and_is_never_echoed(self):
        cases = [
            "IBAN GB29 NWBK 6016 1331 9268 19 pay invoice INV-1",
            "pay IBAN: " + "GB29" + "NWBK60161331926819",
            "GB29 NWBK 6016 1331 9268 19",
            # Even alongside matching sort code and account.
            "sort code 08-99-99 account 66374958 "
            "IBAN GB29 NWBK 6016 1331 9268 19",
        ]
        for text in cases:
            with self.subTest(text=text):
                result = self.check(text)
                self.assertEqual(result["verdict"], "HOLD")
                self.assertTrue(result["facts"]["iban_present"])
                blob = json.dumps(result)
                self.assertNotIn("GB29", blob)
                self.assertNotIn("60161331926819", blob)
                self.assertNotIn("9268", blob.replace("****", ""))

    def test_phone_parentheses_0044_and_slash_formats_block(self):
        for phone in ("(07700) 900123", "(07700)/900123",
                      "0044 7700 900123", "0044 (0)7700 900123",
                      "07700/900123", "+44/7700/900123",
                      "0044/7700/900123"):
            with self.subTest(phone=phone):
                result = self.check(
                    "sort code 08-99-99 account 66374958 call " + phone)
                self.assertEqual(result["verdict"], "DO-NOT-PAY")
                self.assertNotIn("07700900123", json.dumps(result))
        # The pre-held number in parentheses still matches, not blocks.
        preheld = self.check(
            "sort code 08-99-99 account 66374958 call (020) 7946 0958")
        self.assertEqual(preheld["verdict"], "NO-CHANGE-DETECTED")

    def test_underscore_digit_sequences_scrubbed(self):
        result = self.check(
            "Invoice INV-8883_7491 sort code 107999 account 88837491",
            supplier="Acme 107_999 Ltd")
        blob = json.dumps(result)
        self.assertNotIn("8883_7491", blob)
        self.assertNotIn("107_999", blob)
        self.assertIn("[digits redacted]", blob)
        self.assertEqual(
            message_check.scrub_digits("8_8_8_3_7_4_9_1 INV-1001"),
            "[digits redacted] INV-1001")


if __name__ == "__main__":
    unittest.main()
