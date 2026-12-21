# Accounting recipes: Xero, QuickBooks, standard CSV

This tool has no Xero or QuickBooks API integration and claims none.
The integration is the export every accounting package already has:
CSV out, gate check, HTML report filed with the payment run. Two
minutes per payment run, no credentials shared with anything.

## The workflow, every payment run

1. Export the bills about to be paid to CSV (recipes below).
2. Check the batch before releasing anything in the bank:

   ```bash
   supplier-payment-gate check-csv register.json \
     --csv payments.csv --history history.jsonl --record \
     --report payment-run-2026-12-19.html
   ```

3. Pay only the PAY rows, in your bank as usual. HOLD rows wait for
   the named hold to clear. DO-NOT-PAY rows are escalated and the
   supplier is contacted only on the pre-held number.
4. File the HTML report with the payment run. It is masked, so it is
   safe to share with an accountant or auditor.

Exit code is the worst verdict in the batch (PAY 0, HOLD 4,
DO-NOT-PAY 5), so a script or scheduled job can stop a payment run
automatically. `--record` writes PAY rows to history as it goes, so
the same invoice twice in one batch blocks on the second occurrence.

A CSV row can never verify a bank-detail change: spreadsheet rows are
not operator evidence, so a changed account in a batch always HOLDs.
Clear it through the single-payment procedure in the README
(pre-held callback plus Confirmation of Payee), then update the
register with a second person approving.

## Register setup from your accounting package

Export your supplier/contact list once, add the bank columns from
details you verified independently (never from an invoice), then:

```bash
supplier-payment-gate init-register register.json
supplier-payment-gate init-history history.jsonl
supplier-payment-gate import-suppliers register.json \
  --csv suppliers.csv --verified-by "Your Name"
```

Import is atomic: every row registers cleanly or nothing is
imported, with the failing rows named. Overwriting an existing
supplier needs `--approved-by` naming a second person.

Supplier CSV columns (see `examples/suppliers.csv`):
`supplier, sort_code, account, account_name, domain, phone,
verified_by`. A combined 14-digit sort-plus-account field in
`account` is split automatically.

## Standard payments CSV

Columns (see `examples/payments.csv`):
`supplier, invoice_no, amount, currency, sort_code, account, from`.
Headers are matched loosely: case, spaces and punctuation are
ignored, and common aliases work (`Contact`, `Invoice Number`,
`Total`, `Bank Account Number`, and similar). Amounts may carry a
pound sign and thousands commas. A combined 14-digit bank field is
split automatically.

## Xero recipe

1. Contacts: export the contact list to CSV for the register import;
   add `sort_code`, `account`, `domain` and `phone` columns from
   your independently verified records before importing.
2. Payment run: from Bills to pay (or the batch payment screen),
   export the bills you are about to pay to CSV. Make sure the export
   or your added columns carry the bank details you will actually
   pay: `sort_code` and `account` per row. If Xero holds the
   supplier bank account as one field, put it in `account`; the
   combined 14-digit form is split for you.
3. Rename nothing unless a column is missing: `Contact` maps to
   supplier, `Invoice Number` to invoice, `Total` to amount.
4. Run `check-csv` as above, pay the PAY rows, file the report.

Column names vary by Xero report and region. If a row HOLDs as an
unknown supplier, compare the contact name with the register name:
matching is exact after legal-suffix normalisation, on purpose.

## QuickBooks recipe

1. Suppliers: export the supplier list to CSV for the register
   import; add the verified bank, domain and phone columns first.
2. Payment run: from Bills / Expenses, export the bills due to CSV
   with supplier, bill number, amount and the bank details you will
   pay added per row.
3. Aliases handled: `Vendor` maps to supplier, `Bill Number` to
   invoice, `Amount Due`/`Balance` to amount.
4. Run `check-csv`, pay the PAY rows, file the report.

## What this does not do

- No API connection to Xero, QuickBooks or your bank. Nothing is
  paid by this tool; it only decides PAY, HOLD or DO-NOT-PAY.
- No Confirmation of Payee lookup. CoP stays a human record from
  your banking app, bound to the exact account, invoice and amount.
- Modulus checking needs the current Vocalink weight table loaded
  with `--weights` for full sort-code coverage. An uncovered sort
  code HOLDs; unknown never pays.
