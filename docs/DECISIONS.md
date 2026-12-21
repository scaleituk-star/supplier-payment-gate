# Decision table

| Situation | Verdict |
|---|---|
| Details match register, no other flags | PAY |
| Bank change, nothing else | HOLD |
| Bank change + pre-held callback + CoP match | PAY |
| Bank change + only one of callback / CoP | HOLD |
| Callback to a number not pre-held | DO-NOT-PAY |
| Bank change + secrecy or ignore-previous instruction | DO-NOT-PAY |
| Lookalike sender domain | DO-NOT-PAY |
| Sender domain not registered | HOLD |
| Reply-To domain differs and unregistered | HOLD |
| CoP no-match | DO-NOT-PAY |
| CoP close / unavailable / unbound / unrecorded | HOLD |
| Modulus fail | DO-NOT-PAY |
| Modulus unknown, any details including register match | HOLD |
| No pre-held phone, bank change | HOLD |
| Callback/CoP stale, unbound, wrong name, truthy-not-true | HOLD |
| Source missing or not operator, with operator evidence | HOLD (stripped) |
| Amount NaN, infinite, boolean or sub-penny | DO-NOT-PAY |
| Exact duplicate fingerprint | DO-NOT-PAY |
| Same invoice, different amount | HOLD |
| Amount over 3x supplier median | HOLD |
| Supplier not registered | HOLD |
| Invoice PDF embedded JavaScript / launch action | DO-NOT-PAY |
| Invoice PDF edited, printed details differ | HOLD |
| Register audit chain broken | DO-NOT-PAY |
| Paid history not supplied | HOLD |
| Paid history path does not exist | HOLD (init-history to create) |
| `--record` history or parent directory missing | REFUSED before verdict |
| Approver is verifier under spacing/accent/honorific variant | REFUSED (same identity) |
| Partial or near supplier name | HOLD (unknown supplier) |
| Bank change + pressure wording, fully verified | PAY |
| Malformed register file | DO-NOT-PAY |
