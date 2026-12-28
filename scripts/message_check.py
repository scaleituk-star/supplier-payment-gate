"""Paste-in invoice-change message check (email or WhatsApp text).

Reads a pasted message, optionally with raw email headers, and answers
one question: does this message ask you to pay different bank details,
and what must happen before anyone pays?

It never returns PAY. A pasted message is attacker-controlled text, so
the strongest result is NO-CHANGE-DETECTED, which still requires the
normal payment check before money moves. Anything that looks like a
bank-detail change is HOLD until verified by callback to the number
held before the request arrived plus a Confirmation of Payee match,
recorded through the main gate. Secrecy-plus-change, a lookalike
sender domain, a Reply-To mismatch, or a callback number supplied in
the message that differs from the pre-held number are DO-NOT-PAY.

Local only. No network. Full account and phone numbers from the
message are masked in every output.
"""
import re
from urllib.parse import urlparse

import payment_gate as gate

CHANGE_PATTERNS = [
    r"\bnew bank\b", r"\bchanged (our )?bank\b",
    r"\bbank details have changed\b",
    r"\bupdated (bank|payment) details\b",
    r"\buse (this|the following) (new )?(account|bank)\b",
    r"\bpay (in)?to (this|the following|our new) account\b",
    r"\bignore (the )?(previous|old) (invoice|details|account)\b",
    r"\bdisregard (the )?(previous|old)\b",
    r"\bnew account (number|details)\b",
    r"\bremit(tance)?\b[^.\n]{0,60}\b(account|bank|details|replaced|changed)\b",
    r"\bremittance (account|details)\b[^.\n]{0,40}\b(replaced|changed|updated|new)\b",
    r"\b(alternative|replacement|new) account\b",
]
SECRECY = re.compile(
    r"\b(do not (call|tell|mention)|keep (this|it) "
    r"(quiet|confidential|between us)|secret|don'?t tell)\b", re.I)
URGENCY = re.compile(
    r"\b(urgent|immediately|today only|within the hour|asap|"
    r"pay today|before (close|end of day)|overdue.*today)\b", re.I)
# Sort codes arrive as 12-34-56, 12 34 56, 12.34.56, 123456, or
# fully spaced 1 2 3 4 5 6. Accounts arrive contiguous or in grouped
# forms (1234 5678, 1234.5678, 12 34 56 78, fully spaced). Labelled
# forms are trusted
# as bank details; a bare contiguous 6-digit run is only read as a
# sort code when an account follows it, so invoice numbers and dates
# are not mistaken for one.
_SORT_BODY = (r"(?:\d{2}[- .]\d{2}[- .]\d{2}|\d(?:[ .-]\d){5}|\d{6})")
# Labels arrive hyphenated and abbreviated as often as spelled out:
# sort-code, account-number, SC, AC, s/c, a/c. All are bank labels.
_SORT_LABEL = r"(?:sort[\s_-]*code|sort|s\s*/\s*c|sc)"
_ACCOUNT_LABEL = (r"(?:account(?:[\s_-]*(?:no\.?|number|num))?"
                  r"|acct\.?|a\s*/\s*c|ac)")
SORT_LABEL_RE = re.compile(
    r"\b" + _SORT_LABEL + r"\b\s*(?:[:#=]|is\b)?\s*(" + _SORT_BODY
    + r")(?!\d)", re.I)
SORT_RE = re.compile(r"(?<!\d)(\d{2}[- .]\d{2}[- .]\d{2}|\d(?:[ .-]\d){5})"
                     r"(?!\d)")
_ACCOUNT_BODY = (r"(?:\d{4}[ .-]\d{4}|(?:\d{2}[ .-]){3}\d{2}"
                 r"|\d(?:[ .-]\d){7}|\d{6,10})")
ACCOUNT_RE = re.compile(
    r"\b" + _ACCOUNT_LABEL + r"\b\s*(?:[:#=]|is\b)?\s*("
    + _ACCOUNT_BODY + r")(?!\d)", re.I)
BARE_ACCOUNT_RE = re.compile(r"(?<!\d)(" + _ACCOUNT_BODY + r")(?!\d)")
BARE_PAIR_RE = re.compile(
    r"(?<!\d)(\d{6}|\d{2}\.\d{2}\.\d{2})[\s,;:/|().\-]+(?:"
    + _ACCOUNT_LABEL
    + r"\b\s*(?:[:#=]|is\b)?\s*)?("
    + _ACCOUNT_BODY + r")(?!\d)", re.I)
# A payment instruction pointing at bank details, even with no
# change claim and no digits: partial instructions still hold. The
# generic label fallback catches hyphenated/abbreviated labels whose
# values are malformed, partial or still to follow, so an unreadable
# SC/AC or sort-code/account-number instruction holds instead of
# clearing as no-change.
BANK_INSTRUCTION_RE = re.compile(
    r"\b(?:pay|transfer|send|remit)\b[^.\n]{0,60}"
    r"\b(?:account|bank|sort|sc|ac)\b"
    r"|\b(?:bank|payment) details\s*[:#]"
    r"|\b(?:" + _SORT_LABEL + r"|" + _ACCOUNT_LABEL + r")\b"
    r"\s*(?:[:#=]|is\b)\s*\S"
    r"|\b(?:" + _SORT_LABEL + r"|" + _ACCOUNT_LABEL + r")\b"
    r"\s*(?:[:#=]|is\b)?\s*\d"
    r"|\b(?:sc|s\s*/\s*c|sort[\s_-]*code)\b[^.\n]{0,40}"
    r"\b(?:ac|a\s*/\s*c|account[\s_-]*(?:number|no\.?))\b"
    r"|\b(?:ac|a\s*/\s*c|account[\s_-]*(?:number|no\.?))\b[^.\n]{0,40}"
    r"\b(?:sc|s\s*/\s*c|sort[\s_-]*code)\b", re.I)
# Any run of 6+ digits, contiguous or grouped with spaces, hyphens,
# dots, slashes or underscores, is scrubbed from echoed output: invoice
# references, amounts, supplier names and domains (where dots and
# slashes are the natural separators) are attacker-controlled too.
_DIGIT_RUN_RE = re.compile(r"\+?\d(?:[ ./_-]?\d){5,}")


def scrub_digits(value):
    """Redact every 6+ digit sequence from a string about to be echoed."""
    if not isinstance(value, str):
        return value
    return _DIGIT_RUN_RE.sub("[digits redacted]", value)


def _scrub_obj(obj):
    if isinstance(obj, str):
        return scrub_digits(obj)
    if isinstance(obj, list):
        return [_scrub_obj(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_scrub_obj(item) for item in obj)
    if isinstance(obj, dict):
        return {scrub_digits(key) if isinstance(key, str) else key:
                _scrub_obj(item) for key, item in obj.items()}
    return obj
AMOUNT_RE = re.compile(r"(?:£|GBP\s?)\s?([\d,]+\.\d{2})", re.I)
INVOICE_RE = re.compile(r"\b(?:invoice|inv)[\s#:.-]*([A-Z0-9][A-Z0-9_-]{2,})\b", re.I)
# UK numbers arrive as 07700 900123, (07700) 900123, (020) 7946 0958,
# +44 7700 900123, +44 (0)7700 900123, 0044 7700 900123, dotted
# 07700.900.123 or slashed 07700/900123. All normalise to the
# 11-digit national form before comparison with the pre-held number.
PHONE_RE = re.compile(
    r"(?:(?:\+44|0044)[\s./-]*(?:\(0\)[\s./-]*)?(?:[\s./-]?\d){10}"
    r"|\(\d{3,5}\)[\s./-]*(?:[\s./-]?\d){6,8}"
    r"|0(?:[\s./-]?\d){9,10})\b")
# An IBAN is a bank instruction this check cannot compare with the
# sort-code/account register, so it always HOLDs and is never echoed.
# Labelled or bare, spaced in fours or contiguous.
IBAN_RE = re.compile(
    r"\bIBAN\b\s*(?:[:#=]|is\b)?\s*"
    r"([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?)"
    r"|\b([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?)\b",
    re.I)
URL_RE = re.compile(r"https?://[^\s<>()\"']+", re.I)
HEADER_RE = re.compile(r"^(From|Reply-To|Subject|Authentication-Results):\s*(.+)$",
                       re.I | re.M)
WHATSAPP_SENDER_RE = re.compile(
    r"^\[?\d{1,2}[:/]\d{2}[^\]]*\]?\s*(\+?[\d\s-]{10,16}):", re.M)


def _digits(value):
    return re.sub(r"\D", "", value or "")


def parse_headers(text):
    """Extract From/Reply-To/Subject from pasted raw headers, if present."""
    headers = {}
    for name, value in HEADER_RE.findall(text or ""):
        headers.setdefault(name.lower(), value.strip())
    return headers


def extract(text):
    """Pull payment facts out of pasted text. Values stay untrusted."""
    text = text or ""
    sort_matches = list(SORT_LABEL_RE.finditer(text)) + list(SORT_RE.finditer(text))
    account_matches = list(ACCOUNT_RE.finditer(text))
    pairs = list(BARE_PAIR_RE.finditer(text))
    iban_matches = [m for m in IBAN_RE.finditer(text)
                    if 15 <= len(re.sub(r"\s", "", m.group(1) or m.group(2) or "")) <= 34]
    bank_spans = [m.span() for m in sort_matches + account_matches + pairs]
    bank_spans += [m.span() for m in iban_matches]
    sort_candidates = {_digits(m.group(1)) for m in sort_matches}
    account_candidates = {_digits(m.group(1)) for m in account_matches}
    for pair in pairs:
        sort_candidates.add(_digits(pair.group(1)))
        account_candidates.add(_digits(pair.group(2)))
    # Bare account following any sort code (formatted or labelled).
    for m in sort_matches:
        tail = text[m.end():m.end() + 80]
        bare = BARE_ACCOUNT_RE.search(tail)
        if bare:
            account_candidates.add(_digits(bare.group(1)))
            bank_spans.append((m.end() + bare.start(), m.end() + bare.end()))
    sort_candidates.discard("")
    account_candidates.discard("")
    sort_value = next(iter(sort_candidates)) if len(sort_candidates) == 1 else (sorted(sort_candidates)[0] if sort_candidates else None)
    account = next(iter(account_candidates)) if len(account_candidates) == 1 else (sorted(account_candidates)[0] if account_candidates else None)
    multiple_bank_details = len(sort_candidates) > 1 or len(account_candidates) > 1
    amount = AMOUNT_RE.search(text)
    invoice = INVOICE_RE.search(text)
    phones = []
    for phone_match in PHONE_RE.finditer(text):
        # A sort code plus spaced account can look like a phone
        # number starting mid-sort-code; bank digits are not a
        # callback number.
        if any(phone_match.start() < end and start < phone_match.end()
               for start, end in bank_spans):
            continue
        digits = _digits(phone_match.group(0))
        if digits.startswith("00440") and len(digits) == 15:
            digits = digits[4:]
        elif digits.startswith("0044") and len(digits) == 14:
            digits = "0" + digits[4:]
        elif digits.startswith("440") and len(digits) == 13:
            digits = digits[2:]
        elif digits.startswith("44") and len(digits) == 12:
            digits = "0" + digits[2:]
        if len(digits) == 11 and digits not in phones:
            phones.append(digits)
    links = sorted({urlparse(u).netloc.lower().rstrip(".")
                    for u in URL_RE.findall(text) if urlparse(u).netloc})
    sender = WHATSAPP_SENDER_RE.search(text)
    return {
        "sort_code": _digits(sort_value) if sort_value else None,
        "account": account,
        "amount": amount.group(1).replace(",", "") if amount else None,
        "invoice_no": invoice.group(1) if invoice else None,
        "phones_in_message": phones,
        "link_domains": links,
        "whatsapp_sender": _digits(sender.group(1)) if sender else None,
        "change_claim": any(re.search(p, text, re.I)
                            for p in CHANGE_PATTERNS),
        "secrecy": bool(SECRECY.search(text)),
        "urgency": bool(URGENCY.search(text)),
        "bank_instruction": bool(BANK_INSTRUCTION_RE.search(text)),
        "iban_present": bool(iban_matches),
        "multiple_bank_details": multiple_bank_details,
        "sort_candidate_count": len(sort_candidates),
        "account_candidate_count": len(account_candidates),
    }


def _domain_verdict(domain, known_domains):
    if not domain or not known_domains:
        return None
    if domain in known_domains:
        return "match"
    folded = gate._fold_domain(domain)
    for known in known_domains:
        if folded == gate._fold_domain(known) or \
                gate.levenshtein(domain, known) <= 2:
            return "lookalike"
    return "unknown"


def check_message(text, register=None, supplier_name=None, headers_text=None):
    """Return verdict dict. Never PAY; pasted text cannot authorise."""
    headers = parse_headers(headers_text if headers_text is not None else text)
    facts = extract(text)
    blocks, holds, evidence = [], [], []

    supplier = None
    if register is not None and supplier_name:
        supplier = gate.find_supplier(register, supplier_name)
        if supplier is None:
            holds.append(f"supplier {supplier_name!r} is not in the "
                         "pre-held register: unknown supplier, never pay "
                         "from a message alone")
    known_domains = list(supplier.get("domains", [])) if supplier else []

    # Sender identity: headers if given, WhatsApp sender number otherwise.
    from_domain, from_problem = gate.parse_sender(headers.get("from", ""))
    if from_problem:
        blocks.append(from_problem)
    verdict_domain = _domain_verdict(from_domain, known_domains)
    if verdict_domain == "lookalike":
        blocks.append(f"sender domain {from_domain} is a lookalike of a "
                      "registered supplier domain")
    elif verdict_domain == "unknown":
        holds.append(f"sender domain {from_domain} is not a registered "
                     "domain for this supplier")
    elif verdict_domain == "match":
        evidence.append(f"sender domain {from_domain} matches the register "
                        "(necessary, not sufficient: headers can be spoofed)")
    reply_domain, reply_problem = gate.parse_sender(headers.get("reply-to", ""))
    if reply_problem:
        blocks.append(reply_problem)
    elif reply_domain and from_domain and reply_domain != from_domain:
        blocks.append(f"Reply-To domain {reply_domain} differs from sender "
                      f"domain {from_domain}: replies would go elsewhere")
    if headers.get("authentication-results"):
        evidence.append("Authentication-Results header present; noted only, "
                        "never trusted as sender binding from pasted text")

    # Bank details in the message versus the pre-held register.
    details_match = None
    if facts.get("multiple_bank_details"):
        holds.append("message contains multiple distinct bank details: "
                     "additional or alternative details can never clear "
                     "as no-change, verify on the pre-held number")
    if facts["sort_code"] and facts["account"]:
        try:
            sort6, acct8, _ = gate.normalize_bank(facts["sort_code"],
                                                  facts["account"])
        except ValueError as exc:
            blocks.append(f"bank details in message are malformed: {exc}")
            sort6 = acct8 = None
        if sort6:
            masked = f"{gate.mask_sort(sort6)} {gate.mask_account(acct8)}"
            evidence.append(f"message asks payment to {masked}")
            mod = gate.modulus_check(sort6, acct8)
            if mod["status"] == "fail":
                blocks.append("modulus check fails for the details in the "
                              "message: they cannot be right")
            elif mod["status"] == "unknown":
                holds.append("modulus unknown for this sort code without "
                             "the official weight table: unknown, not a pass")
            if supplier is None:
                holds.append("bank details in message cannot be compared "
                             "with a pre-held register entry: supply the "
                             "register and supplier, or treat the details "
                             "as unverified")
            else:
                details_match = gate.account_hash(
                    register["salt"], sort6, acct8) == supplier["account_hash"]
                if details_match:
                    evidence.append("details match the pre-held register")
                else:
                    holds.append("details differ from the pre-held register "
                                 f"({supplier['sort_masked']} "
                                 f"{supplier['account_masked']}): this is a "
                                 "bank-detail change, whoever sent it")
    elif facts["sort_code"] or facts["account"]:
        # Partial details hold with or without a register or a change
        # claim: half a bank instruction can never be compared, so it
        # can never clear. Values stay masked; nothing is echoed.
        present = ("sort code only" if facts["sort_code"]
                   else "account number only")
        holds.append(f"partial bank details in message ({present}): no "
                     "complete sort code and account pair to compare "
                     "with the pre-held register, do not pay from "
                     "this message")
    elif facts["change_claim"] or facts["bank_instruction"]:
        holds.append("message gives a bank payment instruction but no "
                     "complete sort code and account could be read: "
                     "treat as a change request, do not pay from "
                     "this message")

    if facts.get("iban_present"):
        holds.append("message gives an IBAN: it cannot be compared "
                     "with the pre-held sort code and account register, "
                     "so treat it as unverified bank details and verify "
                     "on the pre-held number before paying")
    if facts["change_claim"]:
        holds.append("message claims new or changed bank details")
    if facts["secrecy"] and (facts["change_claim"] or details_match is False
                             or facts["bank_instruction"]
                             or facts.get("multiple_bank_details")
                             or facts.get("iban_present")
                             or bool(facts["sort_code"]) != bool(facts["account"])):
        blocks.append("secrecy instruction combined with a bank-detail "
                      "change: classic impersonation pattern")
    elif facts["secrecy"]:
        holds.append("secrecy instruction in message")
    if facts["urgency"]:
        holds.append("urgency pressure in message: urgency never shortens "
                     "verification")

    # Callback numbers: only the pre-held number counts. A number in the
    # message that differs from it is a block, not a contact.
    preheld_hash = supplier.get("phone_hash") if supplier else None
    for phone in facts["phones_in_message"]:
        if preheld_hash and register is not None:
            same, _ = gate.phone_hash(register["salt"], phone)
            if same == preheld_hash:
                evidence.append("phone number in message matches the "
                                "pre-held callback number")
                continue
            blocks.append("message supplies a callback number "
                          f"({gate.mask_phone(phone)}) that is not the "
                          "pre-held number: do not call it to verify")
        else:
            holds.append("message supplies a phone number "
                         f"({gate.mask_phone(phone)}): never verify a "
                         "change by calling a number from the request")
    if facts["whatsapp_sender"]:
        sender = facts["whatsapp_sender"]
        if sender.startswith("44") and len(sender) == 12:
            sender = "0" + sender[2:]
        if preheld_hash and register is not None:
            same, _ = gate.phone_hash(register["salt"], sender)
            if same == preheld_hash:
                evidence.append("WhatsApp sender number matches the "
                                "pre-held number (displayed numbers can "
                                "still be spoofed or SIM-swapped)")
            else:
                holds.append("WhatsApp sender number "
                             f"({gate.mask_phone(sender)}) is not the "
                             "pre-held number for this supplier")
        else:
            holds.append("WhatsApp sender number present but no pre-held "
                         "number to compare it with")
    for domain in facts["link_domains"]:
        link_verdict = _domain_verdict(domain, known_domains)
        if link_verdict == "lookalike":
            blocks.append(f"link domain {domain} is a lookalike of a "
                          "registered supplier domain")
        elif link_verdict == "unknown":
            holds.append(f"link domain {domain} is not a registered "
                         "domain for this supplier")

    if facts["amount"]:
        evidence.append(f"amount in message: GBP {facts['amount']}")
    if facts["invoice_no"]:
        evidence.append(f"invoice reference in message: {facts['invoice_no']}")

    if blocks:
        verdict = "DO-NOT-PAY"
    elif holds:
        verdict = "HOLD"
    else:
        verdict = "NO-CHANGE-DETECTED"
    # Every echoed field is scrubbed, not just the bank fields:
    # supplier names, domains, invoice references and amounts in
    # pasted text are attacker-controlled and can carry the very
    # digit sequences this output must never repeat.
    return _scrub_obj({
        "verdict": verdict,
        "blocks": blocks,
        "holds": holds,
        "evidence": evidence,
        "facts": {**{k: v for k, v in facts.items()
                     if k not in ("sort_code", "account",
                                  "phones_in_message",
                                  "whatsapp_sender")},
                  "sort_code_masked": (gate.mask_sort(facts["sort_code"])
                                       if facts["sort_code"] else None),
                  "account_masked": (gate.mask_account(facts["account"])
                                     if facts["account"] else None)},
        "next_step": next_step(verdict),
        "callback_script": CALLBACK_SCRIPT if verdict != "NO-CHANGE-DETECTED"
        else None,
        "cop_checklist": COP_CHECKLIST if verdict == "HOLD" else None,
        "limits": LIMITS,
    })


CALLBACK_SCRIPT = (
    "Call the number held in your register from before this request "
    "arrived. Never a number from the message. Say: \"We received a "
    "request to change your bank details. I am calling the number we "
    "already hold to confirm. Did you send it, and what are the last "
    "digits of the account we should pay?\" Record who you spoke to, "
    "when, and the invoice and amount confirmed, in the main gate.")
COP_CHECKLIST = [
    "Run Confirmation of Payee in your banking app on the new details.",
    "The checked account name must match the supplier on your register.",
    "Record result, recorder and time bound to the account hash, this "
    "invoice and this amount through the main check command.",
    "A close match or no match is not a pass: stop and re-verify.",
]
LIMITS = (
    "Pasted text only. This cannot prove who sent the message, cannot "
    "see mailbox authentication you did not paste, cannot hear a voice "
    "note or judge a cloned voice, and never authorises payment. "
    "NO-CHANGE-DETECTED still needs the normal payment check.")


def next_step(verdict):
    if verdict == "DO-NOT-PAY":
        return ("Do not pay. Contact the supplier on the pre-held number "
                "to warn them, and report the message through your "
                "bank and Action Fraud routes if money was requested.")
    if verdict == "HOLD":
        return ("Hold payment. Verify by callback to the pre-held number "
                "plus Confirmation of Payee, recorded through the main "
                "gate, before paying anything.")
    return ("No change detected in this text. Still run the normal "
            "payment check against the register and paid history "
            "before paying.")


DEMO_MESSAGES = [
    ("WhatsApp bank-change impersonation",
     "[09:41, 28/12/2026] +44 7700 900123: Hi, it's Acme Supplies. "
     "Urgent, our bank details have changed. Please pay invoice "
     "INV-1002, £480.00 to sort code 10-79-99 account 88837491 today. "
     "Do not call the office, keep this between us. Call me on "
     "07700 900123 to confirm."),
    ("Email lookalike sender",
     "From: Acme Accounts <accounts@acrne.example.co.uk>\n"
     "Reply-To: payments@acrne.example.co.uk\n"
     "Subject: Updated bank details\n\n"
     "Our updated bank details: sort code 10-79-99, account 88837491. "
     "Invoice INV-1003 for £480.00. Pay immediately."),
    ("Ordinary invoice, details unchanged",
     "From: Acme Accounts <accounts@acme.example.co.uk>\n"
     "Subject: Invoice INV-1001\n\n"
     "Invoice INV-1001 for £480.00. Payment details unchanged: "
     "sort code 08-99-99 account 66374958. Thank you."),
]


def run_demo():
    register = gate.new_register(salt="demo-salt")
    gate.register_add(register, "Acme Supplies Ltd", "08-99-99", "66374958",
                      domains=["acme.example.co.uk"],
                      phone="020 7946 0958", verified_by="Demo Operator")
    return [(title, check_message(text, register, "Acme Supplies Ltd"))
            for title, text in DEMO_MESSAGES]


def print_result(result):
    print(result["verdict"])
    for label, items in (("BLOCK", result["blocks"]),
                         ("HOLD", result["holds"]),
                         ("EVIDENCE", result["evidence"])):
        for item in items:
            print(f"  {label}: {item}")
    print(f"  NEXT: {result['next_step']}")
    if result["callback_script"]:
        print(f"  CALLBACK: {result['callback_script']}")
    if result["cop_checklist"]:
        for item in result["cop_checklist"]:
            print(f"  CoP: {item}")
    print(f"  LIMITS: {result['limits']}")
