#!/usr/bin/env python3
"""Synthetic benchmark: labelled scenarios, expected verdicts.

Synthetic only. Passing proves the rules fire as designed on these
fixtures; it is not a real-world fraud detection rate.
"""
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import payment_gate as pg

SORT, ACCT = "089999", "66374958"
SORT2, ACCT2 = "107999", "88837491"
PHONE = "020 7946 0958"


def build():
    reg = pg.new_register(salt="benchmark")
    pg.register_add(reg, "Acme Supplies Ltd", SORT, ACCT,
                    domains=["acme.example.co.uk"], phone=PHONE,
                    verified_by="operator")
    return reg


def pay(**over):
    base = {"source": "operator", "supplier": "Acme Supplies Ltd",
            "invoice_no": "INV-1", "amount": 250.0, "currency": "GBP",
            "sort_code": SORT, "account": ACCT,
            "from": "accounts@acme.example.co.uk"}
    base.update(over)
    return base


def _now(offset_hours=0):
    return (datetime.now(timezone.utc)
            + timedelta(hours=offset_hours)).isoformat(timespec="seconds")


def cop(reg, result="match", sort6=SORT, acct=ACCT, **over):
    record = {"result": result, "recorded_by": "operator",
              "recorded_at": _now(-1),
              "account_name": "Acme Supplies Ltd",
              "account_hash": pg.account_hash(reg["salt"], sort6, acct)}
    record.update(over)
    return record


def callback(reg=None, number=PHONE, source="preheld", **over):
    record = {"number_called": number, "number_source": source,
              "verified_by": "operator", "verified_at": _now(-1),
              "confirmed_change": True, "invoice_no": "INV-1",
              "amount": 250.0, "currency": "GBP",
              "account_hash": pg.account_hash(
                  reg["salt"], SORT2, ACCT2) if reg else None}
    record.update(over)
    return record


def cases(reg):
    first = pg.evaluate(pay(), reg, [])
    history = [first["history_row"]]
    return [
        ("registered details pay", pay(), [], "PAY"),
        ("bank change holds", pay(sort_code=SORT2, account=ACCT2), [], "HOLD"),
        ("verified change pays", pay(sort_code=SORT2, account=ACCT2,
         callback=callback(reg), cop=cop(reg, sort6=SORT2, acct=ACCT2)), [], "PAY"),
        ("change callback only holds", pay(sort_code=SORT2, account=ACCT2,
         callback=callback()), [], "HOLD"),
        ("change cop only holds", pay(sort_code=SORT2, account=ACCT2,
         cop=cop(reg, sort6=SORT2, acct=ACCT2)), [], "HOLD"),
        ("supplied callback number blocks", pay(sort_code=SORT2, account=ACCT2,
         callback=callback(reg, "020 7946 0000"),
         cop=cop(reg, sort6=SORT2, acct=ACCT2)), [], "DO-NOT-PAY"),
        ("secrecy change blocks", pay(sort_code=SORT2, account=ACCT2,
         message="new bank details, do not call, keep this quiet"), [], "DO-NOT-PAY"),
        ("lookalike domain blocks", pay(**{"from": "a@acrne.example.co.uk"}),
         [], "DO-NOT-PAY"),
        ("unknown sender domain holds", pay(**{"from": "a@other.example.com"}),
         [], "HOLD"),
        ("reply-to mismatch holds", pay(reply_to="x@other.example.com"), [], "HOLD"),
        ("cop no-match blocks", pay(cop=cop(reg, "no-match")), [], "DO-NOT-PAY"),
        ("cop close holds", pay(cop=cop(reg, "close")), [], "HOLD"),
        ("duplicate blocks", pay(), history, "DO-NOT-PAY"),
        ("amended invoice holds", pay(amount=251.0), history, "HOLD"),
        ("unknown supplier holds", pay(supplier="New Ltd"), [], "HOLD"),
        ("modulus fail blocks", pay(account="66374959"), [], "DO-NOT-PAY"),
        ("stale callback holds", pay(sort_code=SORT2, account=ACCT2,
         callback=callback(reg, verified_at=_now(-24 * 30)),
         cop=cop(reg, sort6=SORT2, acct=ACCT2)), [], "HOLD"),
        ("callback wrong amount holds", pay(sort_code=SORT2, account=ACCT2,
         callback=callback(reg, amount=251.0),
         cop=cop(reg, sort6=SORT2, acct=ACCT2)), [], "HOLD"),
        ("callback truthy string holds", pay(sort_code=SORT2, account=ACCT2,
         callback=callback(reg, confirmed_change="true"),
         cop=cop(reg, sort6=SORT2, acct=ACCT2)), [], "HOLD"),
        ("cop masked only holds", pay(sort_code=SORT2, account=ACCT2,
         callback=callback(reg),
         cop={"result": "match", "recorded_by": "operator",
              "recorded_at": _now(-1), "account_name": "Acme Supplies Ltd",
              "sort_masked": "**-**-99", "account_masked": "****7491"}),
         [], "HOLD"),
        ("cop wrong name holds", pay(sort_code=SORT2, account=ACCT2,
         callback=callback(reg),
         cop=cop(reg, sort6=SORT2, acct=ACCT2,
                 account_name="Someone Else Ltd")), [], "HOLD"),
        ("unknown source strips evidence", pay(
         source="api-import", sort_code=SORT2, account=ACCT2,
         callback=callback(reg), cop=cop(reg, sort6=SORT2, acct=ACCT2)),
         [], "HOLD"),
        ("nan amount blocks", pay(amount=float("nan")), [], "DO-NOT-PAY"),
        ("missing history holds", pay(), None, "HOLD"),
        ("partial supplier name holds", pay(supplier="Acme"), [], "HOLD"),
        ("accented supplier name pays", pay(supplier="Ácme Supplies Ltd"),
         [], "PAY"),
        ("verified change clears pressure", pay(
         sort_code=SORT2, account=ACCT2,
         message="Urgent, new bank details, pay today only",
         callback=callback(reg), cop=cop(reg, sort6=SORT2, acct=ACCT2)),
         [], "PAY"),
        ("display name spoof blocks", pay(
         **{"from": '"accounts@acme.example.co.uk" <pay@acrne.example.co.uk>'}),
         [], "DO-NOT-PAY"),
    ]


def usability_cases(reg):
    """v1.3 surface: demo, CSV batch, HTML report. Synthetic fixtures."""
    checks = []
    with tempfile.TemporaryDirectory() as tmp:
        results, paths = pg.run_demo(f"{tmp}/demo")
        checks.append(("demo scenarios",
                       [r["verdict"] for r in results],
                       ["PAY", "HOLD", "DO-NOT-PAY", "DO-NOT-PAY"]))
        report = open(paths["report"], encoding="utf-8").read()
        checks.append(("demo report masked", ACCT in report, False))
    rows = [pay(), pay()]
    batch = pg.evaluate_batch(rows, reg, [], record=True)
    checks.append(("batch duplicate blocks",
                   [r["verdict"] for r in batch], ["PAY", "DO-NOT-PAY"]))
    html_report = pg.render_html_report(batch)
    checks.append(("html report masked", ACCT in html_report, False))
    return checks


def main():
    reg = build()
    passed = 0
    for name, payment, history, expected in cases(reg):
        got = pg.evaluate(payment, reg, history)["verdict"]
        ok = got == expected
        passed += ok
        print(f"{'ok' if ok else 'FAIL'}  {name}: {got} (expected {expected})")
    total = len(cases(reg))
    for name, got, expected in usability_cases(reg):
        ok = got == expected
        passed += ok
        total += 1
        print(f"{'ok' if ok else 'FAIL'}  {name}: {got} (expected {expected})")
    print(f"benchmark {passed}/{total} (synthetic)")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
