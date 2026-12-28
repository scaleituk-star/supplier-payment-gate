# Changelog

## 1.4.0

- `check-message`: paste an email or WhatsApp invoice-change message
  (headers optional) and get HOLD with a callback script and
  Confirmation of Payee checklist, DO-NOT-PAY for secrecy-plus-change,
  lookalike sender, Reply-To mismatch or a supplied callback number
  that is not pre-held, or NO-CHANGE-DETECTED. It never returns PAY;
  pasted text cannot authorise payment.
- Message-check JSON masks the sort code and never returns it in
  full. Bank details in a message with no pre-held register entry
  to compare against HOLD instead of reading as unchanged.
- Message check reads contiguous, spaced and dotted sort codes and
  account numbers; partial bank instructions HOLD with or without
  a register; an IBAN always HOLDs; callback numbers in
  parenthesised, 0044 and slashed formats are recognised; digit
  sequences, including underscore-grouped, are scrubbed from every
  echoed field.

## 1.3.0

- Usable in two minutes: `pip install` package with a
  `supplier-payment-gate` console command (`pyproject.toml`, engine
  shared with the skill scripts, one implementation), and a
  one-command `demo` with fictional data showing PAY, bank-change
  HOLD, duplicate and lookalike DO-NOT-PAY plus an HTML report.
- CSV in, both ways: `import-suppliers` loads the register from a
  spreadsheet or accounting export atomically (every row or none,
  failing rows named); `check-csv` checks a whole payment run from a
  Xero, QuickBooks or standard CSV export, records PAY rows as it
  goes so a duplicate inside the batch blocks, and exits with the
  worst verdict. Headers and common column aliases are matched
  loosely; a combined 14-digit bank field is split; amounts may
  carry a pound sign and commas. A CSV row is never operator
  evidence, so a bank change in a batch always HOLDs.
- HTML report: `--report` on `check` and `check-csv` writes a
  self-contained masked report to file with the payment run. No full
  account number ever appears; all fields are escaped.
- Accounting recipes in `docs/ACCOUNTING.md`: Xero, QuickBooks and
  standard CSV workflows, CSV only; no accounting API is used.
- 56 tests, 32-case synthetic benchmark.

## 1.2.1

- Paid history is initialised explicitly: new `init-history` command
  creates an empty history, refuses to overwrite, and refuses a
  missing parent directory. A `--history` path that does not exist
  HOLDs; it no longer reads as an empty history, so a typo'd path
  cannot disable duplicate and anomaly checks and pay.
- `--record` refuses before any verdict when the history file or its
  parent directory is missing or not appendable, and the history row
  is written before PAY is printed. No printed PAY without a record,
  no traceback after the verdict.
- Identity normalisation: supplier and person names are case- and
  accent-folded (Café is Cafe), non-Latin names are preserved instead
  of stripping to empty, and honorifics, postnominals and word order are ignored for
  people. "Dr Jane Smith", "Smith, Jane", "Jane-Smith" and
  "Jané Smith" are the same
  identity as "Jane Smith" and cannot act as the distinct second
  approver for a register overwrite.
- 50 tests, 28-case synthetic benchmark.

## 1.2.0

- Missing paid history holds: no `--history` means duplicate and
  anomaly checks cannot run, so no PAY. `--record` requires
  `--history`. An explicitly initialised empty history still pays.
- New `account-hash` command prints the hash that binds callback and
  CoP records to a new account, with a worked bank-change example in
  the README.
- Overwriting an existing supplier in the register requires
  `--approved-by` naming a second person distinct from the verifier;
  the approval is written into the audit chain.
- A fully verified bank change (pre-held callback plus CoP match)
  clears pressure-marker holds. Secrecy and ignore-previous
  instructions still block.
- Supplier matching is exact after name normalisation; containment
  matches are removed.
- A malformed register produces a DO-NOT-PAY verdict from `check`
  and a clean refusal elsewhere, never a traceback.
- 45 tests, 27-case synthetic benchmark.

## 1.1.0

- Callback evidence binds to the account hash, invoice, amount and
  currency, with a named verifier, a fresh (72h) timezone-aware time,
  and `confirmed_change` explicitly true.
- Confirmation of Payee records bind by account hash only, compare the
  checked account name with the register, and must be fresh. Masked
  digits no longer bind.
- No pre-held phone number means a bank change cannot be verified.
- Unknown never pays: modulus unknown holds even on a register match;
  unknown suppliers must be registered before any PAY.
- Source fails closed: only `source: "operator"` carries operator
  evidence; reserved `_eml` and `_pdf_path` JSON keys are ignored.
- Amounts must be finite, positive and exact to the penny. Sender
  headers are parsed as mailboxes, defeating display-name spoofing.
- Duplicates recompute from history fields with normalised invoice
  numbers, and are checked for unknown suppliers too.
- The audit chain now covers supplier entries; supplier edits and log
  truncation are detected. Register-add requires a named verifier and
  valid domains. Inactive suppliers block.
- 38 tests, 24-case synthetic benchmark.

## 1.0.0

- PAY / HOLD / DO-NOT-PAY gate against a pre-held supplier register:
  salted-hash account matching, masked display, hash-chained audit log.
- UK modulus checking: MOD10, MOD11, double-alternate, official
  weight-table import, specification fixtures bundled.
- Bank-detail change procedure: pre-held callback plus Confirmation of
  Payee human record, both bound to the account being paid.
- Email identity checks: lookalike domains, Reply-To mismatch.
- Duplicate payment fingerprint and amount anomaly holds.
- Invoice PDF markers and printed-detail comparison.
- 25 tests, 16-case synthetic benchmark, CI.
