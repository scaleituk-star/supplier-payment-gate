# Safety

- Keep `register.json` and `history.jsonl` private. They hold masked
  digits and salted hashes, not full account numbers, but they still
  map your suppliers and payment patterns.
- The salt lives in the register file. Anyone with the file can test
  candidate account numbers against the hashes offline. File access
  control is the protection; hashing stops casual exposure and log
  leakage, not a determined holder of the file.
- Register entries are the trust anchor. A poisoned first entry makes
  every later check confidently wrong. Verify first details through a
  channel you already trust. Overwriting an existing supplier
  requires `--approved-by` naming a second person distinct from the
  verifier after identity normalisation (case, spacing, punctuation,
  accents, honorifics, postnominals, word order), recorded in the audit chain.
- Paid history is created explicitly with `init-history`. A
  nonexistent history path HOLDs rather than reading as empty, so a
  typo cannot switch off duplicate checks; `--record` refuses before
  any verdict when the history file or its parent directory is
  missing, so a PAY is never printed unrecorded.
- Callback and CoP records are operator assertions. The tool binds
  them to the exact account, invoice and amount, compares the CoP
  account name, and requires named people and fresh times so they are
  auditable; it cannot detect a careless or dishonest operator.
- The audit chain covers the supplier entries themselves, so editing
  a supplier outside register-add, or truncating the log, is detected.
  The chain is not keyed: someone who can rewrite the whole file can
  rebuild a consistent chain. File access control remains the anchor.
- Never pay from details in an email signature, a PDF, or a phone call
  the supplier initiated. Outbound to pre-held contact points only.
- A DO-NOT-PAY verdict is a stop, not an accusation. Preserve the
  original message with headers for your bank or Action Fraud.
