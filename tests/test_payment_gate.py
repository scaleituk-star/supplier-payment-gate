#!/usr/bin/env python3
import json
import tempfile
import sys
import unittest
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import payment_gate as pg

SORT, ACCT = "089999", "66374958"          # Vocalink spec fixture, MOD10 pass
SORT2, ACCT2 = "107999", "88837491"        # Vocalink spec fixture, MOD11 pass
PHONE = "020 7946 0958"                    # Ofcom reserved fictional range


def evaluate(payment, register, history=None, **kw):
    """Tests pass an explicit empty history unless testing its absence."""
    return pg.evaluate(payment, register, [] if history is None else history,
                       **kw)


def make_register():
    reg = pg.new_register(salt="test-salt")
    pg.register_add(reg, "Acme Supplies Ltd", SORT, ACCT,
                    domains=["acme-supplies.example.co.uk"], phone=PHONE,
                    verified_by="operator")
    return reg


def fresh(hours=-1):
    return (datetime.now(timezone.utc)
            + timedelta(hours=hours)).isoformat(timespec="seconds")


def payment(**over):
    base = {"source": "operator", "supplier": "Acme Supplies Ltd",
            "invoice_no": "INV-1001",
            "amount": 480.00, "currency": "GBP",
            "sort_code": SORT, "account": ACCT,
            "from": "accounts@acme-supplies.example.co.uk"}
    base.update(over)
    return base


def cop_match(reg, sort6=SORT, acct=ACCT, **over):
    record = {"result": "match", "recorded_by": "operator",
              "recorded_at": fresh(),
              "account_name": "Acme Supplies Ltd",
              "account_hash": pg.account_hash(reg["salt"], sort6, acct)}
    record.update(over)
    return record


def callback_ok(reg, **over):
    record = {"number_called": PHONE, "number_source": "preheld",
              "verified_by": "operator", "verified_at": fresh(),
              "confirmed_change": True, "invoice_no": "INV-1001",
              "amount": 480.00, "currency": "GBP",
              "account_hash": pg.account_hash(reg["salt"], SORT2, ACCT2)}
    record.update(over)
    return record


class Modulus(unittest.TestCase):
    def test_mod10_spec_pass_and_fail(self):
        self.assertEqual(pg.modulus_check(SORT, ACCT)["status"], "pass")
        self.assertEqual(pg.modulus_check(SORT, "66374959")["status"], "fail")

    def test_mod11_spec_pass_and_fail(self):
        self.assertEqual(pg.modulus_check(SORT2, ACCT2)["status"], "pass")
        self.assertEqual(pg.modulus_check(SORT2, "88837492")["status"], "fail")

    def test_unknown_sort_is_unknown_not_pass(self):
        self.assertEqual(pg.modulus_check("202959", "63748472")["status"],
                         "unknown")

    def test_weights_file_parser_and_dblal(self):
        import tempfile, os
        # DBLAL row: weights alternate 2,1 over account digits.
        row = "040004 040004 DBLAL 0 0 0 0 0 0 2 1 2 1 2 1 2 1\n"
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write(row)
            path = fh.name
        try:
            rows = pg.load_weights(path)
            self.assertEqual(len(rows), 1)
            # account 12345674: products 2,2,6,4,10,6,14,4 digit-sums
            # 2+2+6+4+1+6+5+4=30 -> pass; last digit 5 -> 31 fail
            self.assertEqual(pg.modulus_check("040004", "12345674", rows)["status"], "pass")
            self.assertEqual(pg.modulus_check("040004", "12345675", rows)["status"], "fail")
        finally:
            os.unlink(path)

    def test_normalize_padding_and_ambiguous(self):
        sort, acct, _ = pg.normalize_bank("08-99-99", "123456")
        self.assertEqual(acct, "00123456")
        with self.assertRaises(ValueError):
            pg.normalize_bank(SORT, "1234567890")
        with self.assertRaises(ValueError):
            pg.normalize_bank("12345", ACCT)


class Register(unittest.TestCase):
    def test_masked_and_no_full_account_stored(self):
        reg = make_register()
        blob = json.dumps(reg)
        self.assertNotIn(ACCT, blob)
        self.assertNotIn("7946 0958", blob)
        self.assertIn("****4958", blob)

    def test_chain_tamper_detected(self):
        reg = make_register()
        ok, _ = pg.verify_chain(reg)
        self.assertTrue(ok)
        reg["audit"][0]["detail"] = "edited"
        ok, _ = pg.verify_chain(reg)
        self.assertFalse(ok)

    def test_register_refuses_modulus_fail(self):
        reg = pg.new_register(salt="s")
        with self.assertRaises(ValueError):
            pg.register_add(reg, "Bad Ltd", SORT, "66374959",
                            verified_by="operator")

    def test_register_unknown_needs_reason(self):
        reg = pg.new_register(salt="s")
        with self.assertRaises(ValueError):
            pg.register_add(reg, "New Ltd", "202959", "63748472",
                            verified_by="operator")
        supplier, _ = pg.register_add(reg, "New Ltd", "202959", "63748472",
                                      allow_unchecked=True,
                                      reason="verified in branch",
                                      verified_by="operator")
        self.assertEqual(supplier["modulus_at_registration"], "unknown")


class Gate(unittest.TestCase):
    def setUp(self):
        self.reg = make_register()

    def test_register_match_pays(self):
        r = evaluate(payment(), self.reg)
        self.assertEqual(r["verdict"], "PAY")
        self.assertNotIn(ACCT, json.dumps(r))

    def test_bank_change_holds(self):
        r = evaluate(payment(sort_code=SORT2, account=ACCT2), self.reg)
        self.assertEqual(r["verdict"], "HOLD")

    def test_bank_change_verified_callback_and_cop_pays(self):
        r = evaluate(payment(
            sort_code=SORT2, account=ACCT2,
            callback=callback_ok(self.reg),
            cop=cop_match(self.reg, SORT2, ACCT2)), self.reg)
        self.assertEqual(r["verdict"], "PAY")

    def test_callback_to_supplied_number_blocks(self):
        r = evaluate(payment(
            sort_code=SORT2, account=ACCT2,
            callback=callback_ok(self.reg, number_called="020 7946 0000"),
            cop=cop_match(self.reg, SORT2, ACCT2)), self.reg)
        self.assertEqual(r["verdict"], "DO-NOT-PAY")

    def test_change_with_secrecy_blocks(self):
        r = evaluate(payment(
            sort_code=SORT2, account=ACCT2,
            message="Urgent, new bank details, do not call us, keep this quiet"),
            self.reg)
        self.assertEqual(r["verdict"], "DO-NOT-PAY")

    def test_lookalike_domain_blocks(self):
        r = evaluate(payment(
            **{"from": "accounts@acme-supplies.example.co.uk".replace(
                "acme", "acrne")}), self.reg)
        self.assertEqual(r["verdict"], "DO-NOT-PAY")

    def test_replyto_mismatch_holds(self):
        r = evaluate(payment(reply_to="pay@other.example.com"), self.reg)
        self.assertEqual(r["verdict"], "HOLD")

    def test_cop_no_match_blocks(self):
        cop = cop_match(self.reg)
        cop["result"] = "no-match"
        r = evaluate(payment(cop=cop), self.reg)
        self.assertEqual(r["verdict"], "DO-NOT-PAY")

    def test_cop_unbound_holds(self):
        cop = cop_match(self.reg, SORT2, ACCT2)
        r = evaluate(payment(cop=cop), self.reg)
        self.assertEqual(r["verdict"], "HOLD")

    def test_duplicate_blocks_and_amended_holds(self):
        first = evaluate(payment(), self.reg)
        history = [first["history_row"]]
        self.assertEqual(evaluate(payment(), self.reg, history)["verdict"],
                         "DO-NOT-PAY")
        self.assertEqual(evaluate(payment(amount=481.00), self.reg,
                                     history)["verdict"], "HOLD")

    def test_amount_anomaly_holds(self):
        history = []
        for i, amt in enumerate((100, 110, 105)):
            r = evaluate(payment(invoice_no=f"INV-{i}", amount=amt), self.reg)
            history.append(r["history_row"])
        r = evaluate(payment(invoice_no="INV-9", amount=900), self.reg, history)
        self.assertEqual(r["verdict"], "HOLD")

    def test_unknown_supplier_holds(self):
        r = evaluate(payment(supplier="Unknown Ltd"), self.reg)
        self.assertEqual(r["verdict"], "HOLD")

    def test_webhook_strips_operator_fields(self):
        r = evaluate(payment(
            source="webhook", sort_code=SORT2, account=ACCT2,
            callback=callback_ok(self.reg),
            cop=cop_match(self.reg, SORT2, ACCT2)), self.reg)
        self.assertEqual(r["verdict"], "HOLD")

    def test_modulus_fail_blocks(self):
        r = evaluate(payment(account="66374959"), self.reg)
        self.assertEqual(r["verdict"], "DO-NOT-PAY")


class Hardening(unittest.TestCase):
    def setUp(self):
        self.reg = make_register()

    def change(self, **over):
        base = dict(sort_code=SORT2, account=ACCT2,
                    callback=callback_ok(self.reg),
                    cop=cop_match(self.reg, SORT2, ACCT2))
        base.update(over)
        return evaluate(payment(**base), self.reg)

    def test_callback_bound_to_account_invoice_amount(self):
        self.assertEqual(self.change()["verdict"], "PAY")
        for over in ({"account_hash": "0" * 64},
                     {"invoice_no": "INV-9999"},
                     {"amount": 481.00},
                     {"currency": "EUR"},
                     {"verified_by": ""},
                     {"confirmed_change": "true"},
                     {"confirmed_change": 1}):
            r = self.change(callback=callback_ok(self.reg, **over))
            self.assertEqual(r["verdict"], "HOLD", over)

    def test_callback_and_cop_freshness(self):
        for stamp in (fresh(-24 * 30), fresh(24), "not-a-time",
                      "2026-12-19T09:00:00"):
            r = self.change(callback=callback_ok(self.reg,
                                                 verified_at=stamp))
            self.assertEqual(r["verdict"], "HOLD", stamp)
            r = self.change(cop=cop_match(self.reg, SORT2, ACCT2,
                                          recorded_at=stamp))
            self.assertEqual(r["verdict"], "HOLD", stamp)

    def test_cop_hash_only_and_name_compare(self):
        masked_only = {"result": "match", "recorded_by": "operator",
                       "recorded_at": fresh(),
                       "account_name": "Acme Supplies Ltd",
                       "sort_masked": "**-**-99",
                       "account_masked": "****7491"}
        self.assertEqual(self.change(cop=masked_only)["verdict"], "HOLD")
        r = self.change(cop=cop_match(self.reg, SORT2, ACCT2,
                                      account_name="Someone Else Ltd"))
        self.assertEqual(r["verdict"], "HOLD")
        # Legal-suffix and punctuation differences still compare equal.
        r = self.change(cop=cop_match(self.reg, SORT2, ACCT2,
                                      account_name="ACME SUPPLIES LIMITED"))
        self.assertEqual(r["verdict"], "PAY")

    def test_no_preheld_phone_holds_change(self):
        reg = pg.new_register(salt="test-salt")
        pg.register_add(reg, "Acme Supplies Ltd", SORT, ACCT,
                        domains=["acme-supplies.example.co.uk"],
                        verified_by="operator")
        r = evaluate(payment(sort_code=SORT2, account=ACCT2,
                                callback=callback_ok(reg),
                                cop=cop_match(reg, SORT2, ACCT2)), reg)
        self.assertEqual(r["verdict"], "HOLD")
        self.assertTrue(any("no pre-held phone" in h for h in r["holds"]))

    def test_modulus_unknown_never_pays(self):
        reg = pg.new_register(salt="test-salt")
        pg.register_add(reg, "New Ltd", "202959", "63748472",
                        domains=["new.example.co.uk"], phone=PHONE,
                        allow_unchecked=True, reason="verified in branch",
                        verified_by="operator")
        r = evaluate(payment(supplier="New Ltd", sort_code="202959",
                                account="63748472",
                                **{"from": "a@new.example.co.uk"}), reg)
        self.assertEqual(r["verdict"], "HOLD")

    def test_source_fails_closed(self):
        for source in (None, "", "api", "import", "webhook", "form",
                       "email", "OPERATOR "):
            pay = payment(sort_code=SORT2, account=ACCT2,
                          callback=callback_ok(self.reg),
                          cop=cop_match(self.reg, SORT2, ACCT2))
            if source is None:
                del pay["source"]
            else:
                pay["source"] = source
            expected = "PAY" if source == "OPERATOR " else "HOLD"
            self.assertEqual(evaluate(pay, self.reg)["verdict"],
                             expected, source)

    def test_internal_keys_in_json_ignored(self):
        r = evaluate(payment(_pdf_path="/etc/passwd",
                                _eml={"from": "x@evil.example.com"}),
                        self.reg)
        self.assertEqual(r["verdict"], "PAY")
        self.assertTrue(any("_pdf_path" in e for e in r["evidence"]))

    def test_amount_must_be_finite(self):
        for amount in (float("nan"), float("inf"), -5, 0, True, "abc",
                       "1e5", 10.005, None):
            r = evaluate(payment(amount=amount), self.reg)
            self.assertEqual(r["verdict"], "DO-NOT-PAY", amount)

    def test_sender_parse_display_name_and_multiple(self):
        spoof = '"accounts@acme-supplies.example.co.uk" <pay@evil.example.com>'
        r = evaluate(payment(**{"from": spoof}), self.reg)
        self.assertEqual(r["verdict"], "HOLD")
        multi = "a@acme-supplies.example.co.uk, b@evil.example.com"
        r = evaluate(payment(**{"from": multi}), self.reg)
        self.assertEqual(r["verdict"], "HOLD")
        legit = "Acme Accounts <accounts@acme-supplies.example.co.uk>"
        r = evaluate(payment(**{"from": legit}), self.reg)
        self.assertEqual(r["verdict"], "PAY")

    def test_duplicate_invoice_normalisation_and_recompute(self):
        history = [{"supplier_norm": "acme supplies",
                    "invoice_no": "INV-01001", "amount": 480.0,
                    "currency": "GBP", "fingerprint": "forged"}]
        r = evaluate(payment(), self.reg, history)
        self.assertEqual(r["verdict"], "DO-NOT-PAY")
        r = evaluate(payment(supplier="Unknown Ltd"), self.reg,
                        [{"supplier_norm": "unknown",
                          "invoice_no": "INV-1001", "amount": 480.0,
                          "currency": "GBP"}])
        self.assertEqual(r["verdict"], "DO-NOT-PAY")

    def test_chain_covers_supplier_edits_and_truncation(self):
        reg = make_register()
        reg["suppliers"][0]["account_hash"] = "0" * 64
        ok, _ = pg.verify_chain(reg)
        self.assertFalse(ok)
        self.assertEqual(evaluate(payment(), reg)["verdict"],
                         "DO-NOT-PAY")
        reg = make_register()
        reg["audit"] = []
        ok, _ = pg.verify_chain(reg)
        self.assertFalse(ok)

    def test_inactive_supplier_blocks(self):
        self.reg["suppliers"][0]["status"] = "suspended"
        # Status is inside the chained digest; re-audit as register-add
        # would, then the gate must still refuse an inactive supplier.
        pg._audit(self.reg, "status_change", "suspended")
        r = evaluate(payment(), self.reg)
        self.assertEqual(r["verdict"], "DO-NOT-PAY")

    def test_register_add_requires_verifier_and_valid_domain(self):
        reg = pg.new_register(salt="s")
        with self.assertRaises(ValueError):
            pg.register_add(reg, "Acme Ltd", SORT, ACCT)
        with self.assertRaises(ValueError):
            pg.register_add(reg, "Acme Ltd", SORT, ACCT,
                            domains=["not a domain"],
                            verified_by="operator")



class Pdf(unittest.TestCase):
    def _pdf(self, text, extra=b""):
        stream = zlib.compress(f"BT ({text}) Tj ET".encode())
        return (b"%PDF-1.4\n1 0 obj<</Length " + str(len(stream)).encode() +
                b"/Filter/FlateDecode>>stream\n" + stream +
                b"\nendstream endobj\n" + extra + b"%%EOF")

    def test_pdf_markers_and_printed_details(self):
        import tempfile, os
        reg = make_register()
        data = self._pdf("Invoice INV-1001 urgent new bank details "
                         "sort 10-79-99 account 88837491")
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as fh:
            fh.write(data)
            path = fh.name
        try:
            flags, text, meta = pg.pdf_markers(path)
            self.assertIn("urgent", text.lower())
            r = evaluate(payment(), reg, pdf_path=path)
            self.assertEqual(r["verdict"], "HOLD")
        finally:
            os.unlink(path)

    def test_pdf_javascript_blocks(self):
        import tempfile, os
        reg = make_register()
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as fh:
            fh.write(self._pdf("Invoice", b"/JavaScript (app.alert()) "))
            path = fh.name
        try:
            r = evaluate(payment(), reg, pdf_path=path)
            self.assertEqual(r["verdict"], "DO-NOT-PAY")
        finally:
            os.unlink(path)


class V12Gaps(unittest.TestCase):
    def setUp(self):
        self.reg = make_register()

    def test_missing_history_holds(self):
        r = pg.evaluate(payment(), self.reg)          # history=None
        self.assertEqual(r["verdict"], "HOLD")
        self.assertTrue(any("paid history not supplied" in h
                            for h in r["holds"]))
        self.assertEqual(evaluate(payment(), self.reg)["verdict"], "PAY")

    def test_record_requires_history_cli(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as td:
            reg_path = os.path.join(td, "register.json")
            pay_path = os.path.join(td, "payment.json")
            pg.save_register(reg_path, self.reg)
            Path(pay_path).write_text(json.dumps(payment()))
            self.assertEqual(pg.main(["check", reg_path, "--input", pay_path,
                                      "--record"]), 2)
            # No --history at all: HOLD exit, never PAY.
            self.assertEqual(pg.main(["check", reg_path, "--input",
                                      pay_path]), 4)
            hist = os.path.join(td, "history.jsonl")
            self.assertEqual(pg.main(["init-history", hist]), 0)
            self.assertEqual(pg.main(["check", reg_path, "--input", pay_path,
                                      "--history", hist, "--record"]), 0)
            self.assertTrue(Path(hist).read_text().strip())

    def test_account_hash_cli_worked_example(self):
        import tempfile, os, io
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as td:
            reg_path = os.path.join(td, "register.json")
            pg.save_register(reg_path, self.reg)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = pg.main(["account-hash", reg_path,
                              "--sort-code", SORT2, "--account", ACCT2])
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn(pg.account_hash(self.reg["salt"], SORT2, ACCT2),
                          text)
            self.assertNotIn(ACCT2, text)
            # The printed hash binds a verified bank change end to end.
            printed = text.split("account_hash: ")[1].strip()
            r = evaluate(payment(
                sort_code=SORT2, account=ACCT2,
                callback=callback_ok(self.reg, account_hash=printed),
                cop=cop_match(self.reg, SORT2, ACCT2,
                              account_hash=printed)), self.reg)
            self.assertEqual(r["verdict"], "PAY")

    def test_register_overwrite_needs_distinct_approver(self):
        with self.assertRaises(ValueError):
            pg.register_add(self.reg, "Acme Supplies Ltd", SORT2, ACCT2,
                            verified_by="operator")
        with self.assertRaises(ValueError):
            pg.register_add(self.reg, "Acme Supplies Ltd", SORT2, ACCT2,
                            verified_by="operator", approved_by="Operator")
        supplier, _ = pg.register_add(
            self.reg, "Acme Supplies Ltd", SORT2, ACCT2,
            domains=["acme-supplies.example.co.uk"], phone=PHONE,
            verified_by="operator", approved_by="second person")
        self.assertEqual(supplier["approved_by"], "second person")
        ok, _ = pg.verify_chain(self.reg)
        self.assertTrue(ok)
        self.assertIn("overwrite approved_by=second person",
                      self.reg["audit"][-1]["detail"])

    def test_verified_change_clears_pressure(self):
        r = evaluate(payment(
            sort_code=SORT2, account=ACCT2,
            message="Urgent, new bank details, pay today only please",
            callback=callback_ok(self.reg),
            cop=cop_match(self.reg, SORT2, ACCT2)), self.reg)
        self.assertEqual(r["verdict"], "PAY")
        # Secrecy still blocks even with verification records.
        r = evaluate(payment(
            sort_code=SORT2, account=ACCT2,
            message="New bank details, keep this quiet, do not call",
            callback=callback_ok(self.reg),
            cop=cop_match(self.reg, SORT2, ACCT2)), self.reg)
        self.assertEqual(r["verdict"], "DO-NOT-PAY")

    def test_exact_supplier_match_only(self):
        for name in ("Acme", "Acme Supply", "Supplies Ltd",
                     "Acme Supplies Ltd Extra"):
            r = evaluate(payment(supplier=name), self.reg)
            self.assertEqual(r["verdict"], "HOLD", name)
            self.assertTrue(any("not in pre-held register" in h
                                for h in r["holds"]), name)
        # Legal suffix normalisation is still an exact match.
        r = evaluate(payment(supplier="ACME SUPPLIES LIMITED"), self.reg)
        self.assertEqual(r["verdict"], "PAY")

    def test_malformed_register_verdict(self):
        for bad in (None, [], "register", {}, {"salt": "x"},
                    {"salt": "x", "suppliers": "nope"},
                    {"salt": "x", "suppliers": [{"name": "A"}]},
                    {"salt": 5, "suppliers": []},
                    {"salt": "x", "suppliers": [], "audit": ["nope"]}):
            r = evaluate(payment(), bad)
            self.assertEqual(r["verdict"], "DO-NOT-PAY", bad)
        import tempfile, os
        with tempfile.TemporaryDirectory() as td:
            reg_path = os.path.join(td, "register.json")
            pay_path = os.path.join(td, "payment.json")
            Path(reg_path).write_text("{not json")
            Path(pay_path).write_text(json.dumps(payment()))
            self.assertEqual(pg.main(["check", reg_path, "--input", pay_path,
                                      "--history",
                                      os.path.join(td, "h.jsonl")]), 5)
            Path(reg_path).write_text(json.dumps({"salt": "x"}))
            self.assertEqual(pg.main(["check", reg_path, "--input", pay_path,
                                      "--history",
                                      os.path.join(td, "h.jsonl")]), 5)
            self.assertEqual(pg.main(["verify-chain", reg_path]), 1)


class V121Gaps(unittest.TestCase):
    def setUp(self):
        self.reg = make_register()

    def _cli_files(self, td):
        import os
        reg_path = os.path.join(td, "register.json")
        pay_path = os.path.join(td, "payment.json")
        pg.save_register(reg_path, self.reg)
        Path(pay_path).write_text(json.dumps(payment()))
        return reg_path, pay_path

    def test_init_history_is_explicit(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as td:
            hist = os.path.join(td, "history.jsonl")
            self.assertEqual(pg.main(["init-history", hist]), 0)
            self.assertEqual(Path(hist).read_text(), "")
            self.assertEqual(pg.load_history(hist), [])
            # Never overwrite an existing history.
            self.assertEqual(pg.main(["init-history", hist]), 2)
            with self.assertRaises(ValueError):
                pg.init_history(hist)
            # Missing parent is a clean refusal, no directories made.
            orphan = os.path.join(td, "nope", "history.jsonl")
            self.assertEqual(pg.main(["init-history", orphan]), 2)
            self.assertFalse(os.path.exists(os.path.join(td, "nope")))

    def test_nonexistent_history_holds_never_pays(self):
        import tempfile, os, io
        from contextlib import redirect_stdout
        with self.assertRaises(pg.HistoryMissing):
            pg.load_history("/tmp/definitely-not-here-xyz/history.jsonl")
        with tempfile.TemporaryDirectory() as td:
            reg_path, pay_path = self._cli_files(td)
            hist = os.path.join(td, "typo-history.jsonl")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = pg.main(["check", reg_path, "--input", pay_path,
                              "--history", hist])
            self.assertEqual(rc, 4)
            text = out.getvalue()
            self.assertIn("HOLD", text)
            self.assertIn("does not exist", text)
            self.assertIn("init-history", text)
            self.assertNotIn("PAY  supplier", text)
            self.assertFalse(os.path.exists(hist))

    def test_record_refuses_before_pay(self):
        import tempfile, os, io
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as td:
            reg_path, pay_path = self._cli_files(td)
            for hist in (os.path.join(td, "missing.jsonl"),
                         os.path.join(td, "no-parent", "history.jsonl")):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = pg.main(["check", reg_path, "--input", pay_path,
                                  "--history", hist, "--record"])
                self.assertEqual(rc, 2, hist)
                text = out.getvalue()
                self.assertIn("REFUSED", text)
                self.assertNotIn("PAY", text)
                self.assertFalse(os.path.exists(hist))
            # Initialised history records and pays, row present.
            hist = os.path.join(td, "history.jsonl")
            self.assertEqual(pg.main(["init-history", hist]), 0)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = pg.main(["check", reg_path, "--input", pay_path,
                              "--history", hist, "--record"])
            self.assertEqual(rc, 0)
            self.assertIn("recorded in history", out.getvalue())
            self.assertEqual(len(pg.load_history(hist)), 1)

    def test_identity_normalisation_distinct_approver(self):
        self.assertEqual(pg.norm_identity("Dr Jane Smith"), "jane smith")
        self.assertEqual(pg.norm_identity("Jane-Smith"), "jane smith")
        self.assertEqual(pg.norm_identity("Jané  Smith."), "jane smith")
        self.assertEqual(pg.norm_identity("JANE\u200d SMITH"), "jane smith")
        for approver in ("Jane  Smith", "Jane-Smith", "Dr Jane Smith",
                         "JANE SMITH.", "Jané Smith", "Jane Smith OBE",
                         "Smith, Jane"):
            reg = pg.new_register(salt="s")
            pg.register_add(reg, "Acme Ltd", SORT, ACCT,
                            verified_by="Jane Smith")
            with self.assertRaises(ValueError, msg=approver):
                pg.register_add(reg, "Acme Ltd", SORT2, ACCT2,
                                verified_by="Jane Smith",
                                approved_by=approver)
        reg = pg.new_register(salt="s")
        pg.register_add(reg, "Acme Ltd", SORT, ACCT,
                        verified_by="Jane Smith")
        supplier, _ = pg.register_add(reg, "Acme Ltd", SORT2, ACCT2,
                                      verified_by="Jane Smith",
                                      approved_by="John Smith")
        self.assertEqual(supplier["approved_by"], "John Smith")

    def test_supplier_identity_unicode_normalisation(self):
        self.assertEqual(pg.norm_name("Café Supplies Ltd"),
                         pg.norm_name("Cafe Supplies Limited"))
        self.assertNotEqual(pg.norm_name("北京供应商"), "")
        reg = pg.new_register(salt="s")
        pg.register_add(reg, "Café Supplies Ltd", SORT, ACCT,
                        domains=["cafe.example.co.uk"], phone=PHONE,
                        verified_by="operator")
        r = evaluate(payment(supplier="CAFE SUPPLIES LIMITED",
                             **{"from": "a@cafe.example.co.uk"}), reg)
        self.assertEqual(r["verdict"], "PAY")
        reg2 = pg.new_register(salt="s")
        pg.register_add(reg2, "北京供应商", SORT, ACCT,
                        domains=["bj.example.co.uk"], phone=PHONE,
                        verified_by="operator")
        self.assertIsNotNone(pg.find_supplier(reg2, "北京供应商"))
        ok, _ = pg.verify_chain(reg2)
        self.assertTrue(ok)

class UsabilityV13(unittest.TestCase):
    """v1.3: demo, CSV import, batch check, HTML report, packaging."""

    def _csv(self, text):
        fh = tempfile.NamedTemporaryFile(
            "w", suffix=".csv", delete=False, encoding="utf-8")
        fh.write(text); fh.close()
        return fh.name

    def test_demo_one_command_scenarios(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "demo"
            results, paths = pg.run_demo(target)
            self.assertEqual([r["verdict"] for r in results],
                             ["PAY", "HOLD", "DO-NOT-PAY", "DO-NOT-PAY"])
            for path in paths.values():
                self.assertTrue(Path(path).is_file())
            report = Path(paths["report"]).read_text(encoding="utf-8")
            self.assertNotIn(ACCT, report)
            with self.assertRaises(ValueError):
                pg.run_demo(target)  # refuses a non-empty directory

    def test_import_suppliers_csv_atomic(self):
        reg = pg.new_register(salt="s")
        good = self._csv(
            "Supplier,Sort Code,Account Number,Domain,Phone\n"
            f"Acme Supplies Ltd,08-99-99,{ACCT},acme.example.co.uk,{PHONE}\n")
        count, errors = pg.import_suppliers_csv(reg, good,
                                                verified_by="operator")
        self.assertEqual((count, errors), (1, []))
        bad = self._csv(
            "supplier,sort_code,account\n"
            f"Beta Ltd,10-79-99,{ACCT2}\n"
            "Gamma Ltd,08-99-99,66374959\n")  # modulus fail row
        count, errors = pg.import_suppliers_csv(reg, bad,
                                                verified_by="operator")
        self.assertEqual(count, 0)
        self.assertTrue(any("row 3" in e for e in errors))
        self.assertIsNone(pg.find_supplier(reg, "Beta Ltd"))  # no partial

    def test_payments_csv_aliases_and_combined_bank(self):
        path = self._csv(
            "Contact,Invoice Number,Total,Bank Account Number,Email\n"
            f'Acme Supplies Ltd,INV-9,"£1,200.00",089999{ACCT},'
            "accounts@acme.example.co.uk\n")
        payments = pg.payments_from_csv(path)
        self.assertEqual(payments[0]["source"], "csv-import")
        self.assertEqual(payments[0]["sort_code"], "089999")
        self.assertEqual(payments[0]["account"], ACCT)
        reg = make_register()
        payments[0]["from"] = "accounts@acme-supplies.example.co.uk"
        results = pg.evaluate_batch(payments, reg, [], record=True)
        self.assertEqual(results[0]["verdict"], "PAY")

    def test_batch_duplicate_inside_run_blocks(self):
        reg = make_register()
        rows = [payment(), payment(),
                payment(invoice_no="INV-1002", sort_code=SORT2,
                        account=ACCT2)]
        results = pg.evaluate_batch(rows, reg, [], record=True)
        self.assertEqual([r["verdict"] for r in results],
                         ["PAY", "DO-NOT-PAY", "HOLD"])

    def test_html_report_escaped_and_masked(self):
        reg = make_register()
        result = evaluate(payment(supplier="<script>alert(1)</script>"), reg)
        report = pg.render_html_report([result])
        self.assertNotIn("<script>alert", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertNotIn(ACCT, report)
        self.assertIn("****4958", report)

    def test_packaging_console_entry(self):
        root = Path(__file__).resolve().parent.parent
        pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('supplier-payment-gate = "payment_gate:main"',
                      pyproject)
        self.assertIn(f'version = "{pg.VERSION}"', pyproject)


if __name__ == "__main__":
    unittest.main()
