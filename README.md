# Supplier Payment Gate

Check a supplier payment before money moves. PAY, HOLD, or DO-NOT-PAY,
with evidence for every line.

![Supplier Payment Gate demo: PAY, HOLD and DO-NOT-PAY outcomes](assets/demo.gif)

Invoice fraud works by changing one thing: the bank details. A real
invoice, a lookalike email, new account, urgency, and the payment is
gone. This gate makes that change impossible to pay by accident.

## Two-minute start

```bash
pip install git+https://github.com/scaleituk-star/supplier-payment-gate.git
supplier-payment-gate demo
```

The demo is fictional data, one command: a PAY, a bank-detail-change
HOLD, a duplicate DO-NOT-PAY and a lookalike-domain DO-NOT-PAY, with
an HTML report written to `supplier-payment-gate-demo/report.html`.
No account, no network, nothing leaves your machine.

Then your own suppliers, from a spreadsheet or accounting export:

```bash
supplier-payment-gate init-register register.json
supplier-payment-gate init-history history.jsonl
supplier-payment-gate import-suppliers register.json \
  --csv suppliers.csv --verified-by "Your Name"
supplier-payment-gate check-csv register.json \
  --csv payments.csv --history history.jsonl --record \
  --report payment-run.html
```

Pay only the PAY rows. Xero, QuickBooks and standard CSV recipes,
column mappings and the payment-run workflow are in
[docs/ACCOUNTING.md](docs/ACCOUNTING.md). Example files:
`examples/suppliers.csv`, `examples/payments.csv`. Working from a
clone instead of pip: `pip install .` in the repo root, or run
`python3 scripts/payment_gate.py` with the same commands.

## Got a message saying bank details changed?

Paste it in before you pay anything. Email text or a WhatsApp
message, headers optional:

```bash
supplier-payment-gate check-message --demo
supplier-payment-gate check-message --register register.json \
  --supplier "Acme Supplies Ltd" --file message.txt
# or paste on stdin; add --headers headers.txt if you have raw headers
```

It reads the sort code, account, amount and invoice from the text,
compares them with your pre-held register, checks the sender domain
and Reply-To for lookalikes, compares any WhatsApp sender or callback
number in the message with the number you held before the request
arrived, and flags urgency and secrecy wording. A change comes back
HOLD with the exact callback script and Confirmation of Payee
checklist. Secrecy plus a change, a lookalike sender, a Reply-To
mismatch, or a callback number supplied in the message that is not
your pre-held number come back DO-NOT-PAY.

It never returns PAY. Pasted text is attacker-controlled, so the best
result is NO-CHANGE-DETECTED, and that still needs the normal payment
check below. It cannot prove who sent a message, cannot hear a voice
note or judge a cloned voice, and cannot see mailbox authentication
you did not paste. Full account and phone numbers from the message
are masked in every output, and digit sequences are scrubbed from
every echoed field, including underscore-grouped digits. Contiguous,
spaced and dotted sort codes and account numbers are read; a partial
bank instruction holds, and an IBAN always holds because it cannot be
compared with the sort-code and account register.

## Limits first

- Local only. No network, no bank lookup, no Confirmation of Payee API.
  CoP and callback results are human records the operator enters; the
  tool checks they exist, name who recorded them, are fresh (72 hours),
  and are bound to the exact account, invoice and amount being paid.
  It cannot check the human told the truth.
- Modulus checking needs the current Vocalink weight table for full
  coverage. Bundled rows are the published specification fixtures only;
  load the official `valacdos.txt` with `--weights`. An uncovered sort
  code is unknown, never a pass. A modulus pass proves the number is
  possible for the sort code, not that the account exists or belongs
  to your supplier.
- PDF inspection is lightweight markers and structure, not a PDF
  parser and not malware analysis.
- The register is only as good as its first entry. Register suppliers
  from details verified independently, never from the invoice asking
  for payment.
- Benchmark and calibration are synthetic fixtures, labelled as such.
  They are not real-world detection rates.

## The rule

PAY only when one of these is true:

1. The bank details exactly match the pre-held supplier register.
2. A bank-detail change was confirmed by a fresh callback to the number
   held before the request arrived, bound to the new account hash, this
   invoice and this amount with `confirmed_change` explicitly true,
   plus a fresh Confirmation of Payee match hash-bound to the new
   details with the checked account name matching the register, both
   recorded by a named operator. No pre-held phone means no verified
   change: re-register the supplier first.

Everything else is HOLD. Unknown never pays: unknown modulus,
unknown supplier, unknown source, stale or unbound evidence. Lookalike sender domains, CoP no-match,
modulus failure, exact duplicates, secrecy-plus-change, and a callback
to a number supplied with the request are DO-NOT-PAY.

## Quick start, single payment

```bash
supplier-payment-gate init-register register.json
supplier-payment-gate init-history history.jsonl
supplier-payment-gate register-add register.json \
  --name "Acme Supplies Ltd" --sort-code 08-99-99 --account 66374958 \
  --domain acme.example.co.uk --phone "020 7946 0958" --verified-by "Your Name"

supplier-payment-gate check register.json \
  --input examples/payment-pay.json --history history.jsonl --record
```

Exit codes: PAY 0, HOLD 4, DO-NOT-PAY 5.

`--history` is required for a PAY: without the paid-history file the
duplicate and amount-anomaly checks cannot run, so the verdict is
HOLD. A history path that does not exist is also HOLD, never an
implicitly empty history: a typo'd path must not disable duplicate
checks. Create a genuinely new history explicitly with
`init-history` (it refuses to overwrite, and refuses a missing parent
directory). `--record` requires `--history`, the file must already
exist, and recording is refused before any verdict if the history
file or its parent directory is missing or not appendable, so a PAY
is never printed and then lost.

### Worked example: a bank-detail change

The supplier asks to be paid to new details. Do not edit the register
yet. First get the hash that binds your verification records to the
new account (the full account number is never printed or stored):

```bash
supplier-payment-gate account-hash register.json \
  --sort-code 10-79-99 --account 88837491
# **-**-99 ****7491
# account_hash: <64 hex chars>
```

Call the number held in the register before the request arrived,
confirm the change for this invoice and amount, run Confirmation of
Payee in your banking app, then put both records, carrying that
`account_hash`, into the payment JSON:

```json
{
  "source": "operator",
  "supplier": "Acme Supplies Ltd",
  "invoice_no": "INV-1002", "amount": 480.0, "currency": "GBP",
  "sort_code": "10-79-99", "account": "88837491",
  "callback": {
    "number_called": "020 7946 0958", "number_source": "preheld",
    "verified_by": "Your Name", "verified_at": "2026-12-19T09:00:00+00:00",
    "confirmed_change": true, "invoice_no": "INV-1002",
    "amount": 480.0, "currency": "GBP",
    "account_hash": "<hash printed above>"
  },
  "cop": {
    "result": "match", "recorded_by": "Your Name",
    "recorded_at": "2026-12-19T09:05:00+00:00",
    "account_name": "Acme Supplies Ltd",
    "account_hash": "<hash printed above>"
  }
}
```

Re-run `check` with `--history history.jsonl --record`. PAY means the
change is verified for this payment; urgency wording in the request
no longer holds it once pre-held verification is complete, but a
secrecy or ignore-previous instruction still blocks outright. Only
then update the register, and overwriting an existing supplier
requires a second approver distinct from the verifier:

```bash
supplier-payment-gate register-add register.json \
  --name "Acme Supplies Ltd" --sort-code 10-79-99 --account 88837491 \
  --domain acme.example.co.uk --phone "020 7946 0958" \
  --verified-by "Your Name" --approved-by "Second Person"
```

The register never stores a full account number or phone number: a
salted hash plus masked digits, with a hash-chained audit log that
detects later edits. Keep `register.json` private anyway; the salt
lives in it.

## What it checks

- UK sort code modulus: MOD10, MOD11 and double-alternate, weight-table
  driven, exceptions 1, 6, 7 and either-check pairs, 6/7-digit padding,
  9-digit Santander substitution, 10-digit refused as ambiguous.
- Pre-held register match by salted hash, masked display everywhere.
  Supplier matching is exact after normalising legal suffixes,
  punctuation, case and accents (Café is Cafe; non-Latin names are
  preserved): a partial or near name is an unknown supplier, never
  an inherited match. People are normalised the same way, plus
  honorifics, postnominals and word order, so "Dr Jane Smith",
  "Smith, Jane", "Jane-Smith" and "Jané Smith" cannot pose as a
  second approver distinct from "Jane Smith". A malformed register
  file is a DO-NOT-PAY verdict, never a crash or a pass.
- Bank-detail change: HOLD until a fresh, payment-bound pre-held
  callback plus a fresh, hash-bound, name-compared CoP match.
- Email identity from the original `.eml`: sender domain against the
  register, lookalike domains (edit distance and confusable folding),
  Reply-To mismatch. Authentication headers are noted, never trusted
  as sender binding.
- Duplicate fingerprint: supplier, normalised invoice (INV-001 is
  INV-1), amount in cents, currency, recomputed from history fields.
  Exact repeat blocks; same invoice at a new amount holds.
- Amount anomaly against the supplier payment history median.
- Invoice PDF markers: pressure and bank-change wording, printed bank
  details against payment details, incremental updates, embedded
  JavaScript and launch actions.
- CoP human record: match, close, no-match, unavailable. Hash-bound
  only (masked digits never bind), checked account name compared with
  the register, recorder and a fresh timezone-aware time required.
- Batch CSV: `check-csv` checks a whole payment run from a Xero,
  QuickBooks or standard export, records PAY rows as it goes so a
  duplicate inside the batch blocks, exits with the worst verdict,
  and writes a masked HTML report to file with the run. A CSV row is
  never operator evidence, so a bank change in a batch always HOLDs
  until verified through the single-payment procedure.
  `import-suppliers` loads the register from CSV atomically: every
  row or none.
- Source fails closed: only `source: "operator"` may carry callback or
  CoP evidence. Missing, unknown, webhook, form or email sources have
  operator-only fields stripped, as are reserved `_eml` and `_pdf_path`
  keys smuggled inside the payment JSON.
- Amount must be a finite positive number to the penny; NaN, infinity,
  booleans and sub-penny amounts block. Sender headers are parsed as
  mailboxes, so a trusted address in the display name cannot hide a
  different sender.

## Tests

```bash
python3 -m unittest discover -s tests
python3 scripts/benchmark.py
python3 scripts/validate_skill.py
python3 scripts/secret_scan.py .
```

81 tests, benchmark 32/32 synthetic, CI on every push. Python standard
library only. MIT licence.

Maintained by Scale IT UK: https://scaleituk.com
