---
name: supplier-payment-gate
description: Use when a supplier invoice is about to be paid, when a pasted email or WhatsApp message asks for bank-detail changes, when bank details have changed or a supplier asks to be paid to a new account, when an invoice email looks urgent or slightly off, or when checking for duplicate payments. Returns PAY, HOLD or DO-NOT-PAY against a pre-held masked supplier register, UK modulus checking, lookalike-domain and Reply-To checks, duplicate fingerprints, PDF markers, and human Confirmation of Payee and pre-held callback records.
---

# Supplier Payment Gate

The fraud is one changed account number on a believable invoice. This
gate compares every payment against details held before the request
arrived, and refuses to call anything PAY on the strength of the
request itself.

## Checks, in order

0. **Show it working first.** `supplier-payment-gate demo` runs four
   fictional scenarios (PAY, bank-change HOLD, duplicate and lookalike
   DO-NOT-PAY) and writes an HTML report. Install:
   `pip install git+https://github.com/scaleituk-star/supplier-payment-gate.git`
   or `pip install .` from a clone.
1. **Register suppliers once, from independent verification.** Bulk:
   `supplier-payment-gate import-suppliers register.json --csv suppliers.csv --verified-by "Name"`
   (atomic, every row or none). Details
   confirmed on a number or channel you already trust, never copied
   from the invoice asking for payment.
   `python3 scripts/payment_gate.py register-add register.json ...`
   Create the paid history explicitly once:
   `python3 scripts/payment_gate.py init-history history.jsonl`
2. **Check every payment before release.**
   `python3 scripts/payment_gate.py check register.json --input payment.json --eml invoice.eml --pdf invoice.pdf --history history.jsonl --record` (history is required for PAY and must exist: a nonexistent history
   path HOLDs, it is never an implicit empty history; `--record`
   requires an existing `--history` file and refuses before any
   verdict if the file or its parent directory is missing)
3. **Act by verdict.**
   - `PAY`: details match the register, or a change was verified by
     pre-held callback plus CoP match. Pay, record in history.
   - `HOLD`: do not pay yet. Clear each named hold, re-run.
   - `DO-NOT-PAY`: do not pay. Escalate, preserve the message, contact
     the supplier only on the pre-held number.
4. **Payment runs.** `supplier-payment-gate check-csv register.json --csv payments.csv --history history.jsonl --record --report run.html`
   checks a Xero, QuickBooks or standard export in one batch; pay only
   PAY rows, file the masked report. Recipes: `docs/ACCOUNTING.md`.
   A CSV row never verifies a bank change; batch changes HOLD.
5. **Bank change procedure.** Call the number held before the request
   arrived, never a number in the request. Confirm the new details,
   run Confirmation of Payee in your banking app, record both with
   names and times, re-run the gate, then update the register with a
   second person approving. Get the binding hash first:
   `python3 scripts/payment_gate.py account-hash register.json --sort-code ... --account ...`
   and put it in both records. Register overwrite requires
   `--approved-by` distinct from `--verified-by` after identity
   normalisation: spacing, punctuation, accents, honorifics,
   postnominals and word order do not make one person into two.

## Rules

- **The request never verifies itself.** Callback numbers, CoP results
  and agreement claims supplied with the payment request are stripped
  or blocked. Binding evidence comes from pre-held data and named
  operators.
- **Unknown is not a pass.** Uncovered sort code, missing CoP, unknown
  supplier, unknown source, stale evidence, missing paid history:
  HOLD, never PAY. Supplier names match exactly after normalisation;
  a partial name is unknown. A malformed register is DO-NOT-PAY.
- **Evidence binds to this payment.** Callback records carry the new
  account hash, invoice, amount, named verifier, fresh time and
  explicit `confirmed_change: true`. CoP records are hash-bound with
  the checked account name compared. Masked digits never bind.
- **Masked everywhere.** Full account numbers never enter the register,
  history, audit log or output.
- **Evidence, not accusation.** Tell a supplier you are verifying
  details as routine. Never accuse on a gate verdict alone.

6. **Pasted message check.** For an email or WhatsApp bank-change request,
   run `supplier-payment-gate check-message --register register.json --supplier "Supplier Ltd" --file message.txt`
   (or pipe the text on stdin; add `--headers headers.txt` for raw email
   headers). It never returns PAY: NO-CHANGE-DETECTED still needs the
   normal payment check, HOLD needs pre-held callback plus Confirmation
   of Payee recorded through the main gate, DO-NOT-PAY means stop and
   warn the supplier on the pre-held number.
