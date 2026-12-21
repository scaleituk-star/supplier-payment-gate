# Design notes

## Why a register, not a score

Lead scoring weighs signals. Supplier payment is different: there is a
ground truth, the details held before the request arrived. So the gate
is rule-based around that truth. Match pays. Change holds until two
independent human verifications bind it. Strong fraud patterns block.
No score lets urgency or a good-looking invoice outvote a changed
account number.

## Adjacent tools

Modulus validators check a number is possible. CoP checks a name
matches an account. Accounts-payable platforms add approval workflows.
None of those alone stops the classic attack, because the fraudulent
account is usually a real account with a matching name. The missing
piece is comparison against pre-held details plus a forced callback
procedure, which is what this gate adds. It complements CoP; it does
not replace it.

## Decisions worth arguing with

- Unknown modulus never pays, including on a register match. If the
  weight table cannot check the number today, the gate says so today.
  See DECISIONS.md.
- Duplicate exact payment blocks rather than holds, because paying the
  same invoice twice is never the right default.
- Amount anomaly is a hold, not a block: legitimate large orders exist.
