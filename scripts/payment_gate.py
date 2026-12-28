#!/usr/bin/env python3
"""Supplier Payment Gate: decide PAY / HOLD / DO-NOT-PAY before money moves.

Stdlib only. Local only: no network, no bank lookup, no Confirmation of
Payee API. CoP and callback results are human records entered by the
operator; this tool checks they are present, fresh, bound to the exact
account being paid, and consistent. It never invents them.

Core rule: a payment is PAY only when the bank details exactly match a
pre-held supplier register entry, or a bank-detail change has been
verified by a callback to the number held before the change request
arrived plus a matching Confirmation of Payee record. Everything else
is HOLD, and strong fraud signals are DO-NOT-PAY.

Full account numbers are never written to the register, audit log or
output. The register stores a salted hash plus masked digits.
"""
import argparse
import copy
import csv
import html
import email
import math
import hashlib
import json
import re
import secrets
import statistics
import sys
import unicodedata
import zlib
from datetime import datetime, timezone
from email import policy
from email.utils import getaddresses
from pathlib import Path

VERSION = "1.4.0"
EXIT = {"PAY": 0, "HOLD": 4, "DO-NOT-PAY": 5}
FRESH_HOURS = 72          # callback / CoP records older than this are stale
MAX_AMOUNT = 999_999_999.99
OPERATOR_FIELDS = ("callback", "cop", "register_override", "verified_by")

# ---------------------------------------------------------------- modulus
# Bundled rows are the published Vocalink specification fixtures only.
# Production use loads the current official valacdos.txt weight table
# with --weights; an uncovered sort code is "unknown", never a pass.
# Row: (start, end, method, 14 weights u..h, exception or None)
BUNDLED_WEIGHTS = [
    ("089999", "089999", "MOD10", (0, 0, 0, 0, 0, 0, 7, 1, 3, 7, 1, 3, 7, 1), None),
    ("107999", "107999", "MOD11", (0, 0, 0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1), None),
]


def load_weights(path):
    """Parse a Vocalink valacdos.txt style weight table."""
    rows = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) < 17:
            continue
        start, end, method = parts[0], parts[1], parts[2].upper()
        try:
            weights = tuple(int(x) for x in parts[3:17])
        except ValueError:
            continue
        exc = None
        if len(parts) > 17:
            try:
                exc = int(parts[17])
            except ValueError:
                exc = None
        if len(start) == 6 and len(end) == 6 and method in ("MOD10", "MOD11", "DBLAL"):
            rows.append((start, end, method, weights, exc))
    return rows


def normalize_bank(sort_code, account):
    """Return (sort6, account8, notes) or raise ValueError with reason."""
    notes = []
    sort6 = re.sub(r"\D", "", str(sort_code or ""))
    acct = re.sub(r"\D", "", str(account or ""))
    if len(sort6) != 6:
        raise ValueError("sort code must be 6 digits")
    if len(acct) in (6, 7):
        acct = acct.zfill(8)
        notes.append("account padded to 8 digits")
    elif len(acct) == 9:
        # Santander style: first digit replaces last sort-code digit.
        sort6 = sort6[:5] + acct[0]
        acct = acct[1:]
        notes.append("9-digit account: Santander sort-code substitution applied")
    elif len(acct) == 10:
        raise ValueError("10-digit account is ambiguous between banks; "
                         "confirm the 8-digit form with the supplier")
    elif len(acct) != 8:
        raise ValueError("account number must be 6 to 9 digits")
    if acct == "00000000":
        raise ValueError("account number is all zeros")
    return sort6, acct, notes


def _check(digits, weights, method, exception):
    products = [d * w for d, w in zip(digits, weights)]
    if method == "DBLAL":
        total = sum(int(ch) for p in products for ch in str(abs(p)))
        if exception == 1:
            total += 27
        return total % 10 == 0
    total = sum(products)
    if method == "MOD10":
        return total % 10 == 0
    if method == "MOD11":
        if exception == 14 and total % 11 != 0 and digits[13] in (0, 1, 9):
            shifted = digits[:6] + [0] + digits[6:13]
            return sum(d * w for d, w in zip(shifted, weights)) % 11 == 0
        return total % 11 == 0
    return False


def modulus_check(sort6, acct8, weight_rows=None):
    """Return dict status pass/fail/unknown with method detail.

    Unknown means no weight row covers the sort code (load the official
    table). Unknown is never treated as a pass by the gate.
    """
    rows = [r for r in (weight_rows or BUNDLED_WEIGHTS) if r[0] <= sort6 <= r[1]]
    if not rows:
        return {"status": "unknown", "methods": [],
                "detail": "no weight row for this sort code; load the "
                          "current Vocalink valacdos.txt with --weights"}
    digits = [int(c) for c in sort6 + acct8]
    # Exception 6: foreign-currency accounts cannot be checked.
    for _, _, method, weights, exc in rows:
        if exc == 6 and digits[6] in (4, 5, 6, 7, 8) and digits[12] == digits[13]:
            return {"status": "unknown", "methods": [method],
                    "detail": "exception 6 foreign-currency account cannot "
                              "be modulus checked"}
    results = []
    for _, _, method, weights, exc in rows:
        w = list(weights)
        if exc == 7 and digits[12] == 9:
            w = [0] * 8 + w[8:]
        results.append((method, _check(digits, w, method, exc), exc))
    # Exceptions 10/11 and 12/13: either paired check may pass.
    exceptions = {r[2] for r in results}
    if exceptions & {10, 11, 12, 13}:
        passed = any(ok for _, ok, _ in results)
    else:
        passed = all(ok for _, ok, _ in results)
    return {"status": "pass" if passed else "fail",
            "methods": [m for m, _, _ in results],
            "detail": "; ".join(f"{m} {'pass' if ok else 'fail'}"
                                for m, ok, _ in results)}


# ---------------------------------------------------------------- masking
def mask_sort(sort6):
    return f"**-**-{sort6[-2:]}"


def mask_account(acct8):
    return f"****{acct8[-4:]}"


def account_hash(salt, sort6, acct8):
    return hashlib.sha256(f"{salt}|{sort6}|{acct8}".encode()).hexdigest()


def phone_hash(salt, phone):
    digits = re.sub(r"\D", "", str(phone or ""))
    if digits.startswith("44") and len(digits) == 12:
        digits = "0" + digits[2:]
    return hashlib.sha256(f"{salt}|phone|{digits}".encode()).hexdigest(), digits


def mask_phone(phone):
    digits = re.sub(r"\D", "", str(phone or ""))
    return f"******{digits[-4:]}" if len(digits) >= 4 else "******"


_LEGAL_SUFFIXES = {"ltd", "limited", "plc", "llp", "lp", "inc", "llc",
                   "gmbh", "bv", "sarl", "pty", "co", "company"}


_FOLD_CHARS = str.maketrans({
    "æ": "ae", "œ": "oe", "ø": "o", "đ": "d", "ð": "d",
    "ł": "l", "þ": "th", "ħ": "h", "ŋ": "n", "ı": "i",
})
_HONORIFICS = {"mr", "mrs", "ms", "miss", "mx", "dr", "doctor",
               "prof", "professor", "sir", "madam", "rev", "fr"}
_POSTNOMINALS = {"obe", "mbe", "cbe", "phd", "md", "bsc", "msc"}


def _fold_text(value):
    """Case/accent-fold text for identity comparison.

    NFKD plus combining-mark removal makes Café and Cafe the same
    identity, casefold handles ß, and format characters (zero-width
    joiners and friends) cannot disguise a name. Non-Latin scripts are
    preserved, not stripped to an empty string.
    """
    text = str(value or "").casefold().replace("&", " and ")
    text = unicodedata.normalize("NFKD", text).translate(_FOLD_CHARS)
    text = "".join(ch for ch in text
                   if not unicodedata.combining(ch)
                   and unicodedata.category(ch) != "Cf")
    text = text.replace("_", " ")
    return re.sub(r"[^\w ]", " ", text, flags=re.UNICODE)


def norm_name(name):
    words = [w for w in _fold_text(name).split()
             if w not in _LEGAL_SUFFIXES]
    return " ".join(words)


def norm_identity(person):
    """Normalise a person's name for distinctness checks.

    Spacing, punctuation, accents, case, word order, honorifics and
    postnominals do not make the same person a second approver:
    "Dr Jane Smith", "Smith, Jane", "Jane-Smith" and "Jané  Smith"
    are one identity. Tokens are sorted, so a reversed name cannot
    pose as a different person.
    """
    words = _fold_text(person).split()
    while words and words[0] in _HONORIFICS:
        words.pop(0)
    while words and words[-1] in _POSTNOMINALS:
        words.pop()
    return " ".join(sorted(words))


def norm_invoice(inv):
    text = re.sub(r"[^a-z0-9]", "", str(inv or "").lower())
    # INV-001 and INV-1 are the same invoice; 000123 and 123 likewise.
    text = re.sub(r"\d+", lambda m: m.group(0).lstrip("0") or "0", text)
    return text or "0"


def amount_cents(amount):
    """Return integer cents for a valid amount, else None.

    Rejects booleans, NaN, infinity, non-numeric strings, zero or
    negative values, amounts over the cap, and sub-penny precision.
    """
    if isinstance(amount, bool) or amount is None:
        return None
    if isinstance(amount, str):
        amount = amount.strip().replace(",", "")
        if not re.fullmatch(r"\d+(\.\d{1,2})?", amount):
            return None
    try:
        value = float(amount)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(value) or value <= 0 or value > MAX_AMOUNT:
        return None
    cents = round(value * 100)
    if abs(value * 100 - cents) > 1e-6:
        return None
    return cents


def parse_timestamp(value):
    """Parse an ISO-8601 timestamp to aware UTC, else None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None          # naive timestamps are not evidence
    return parsed.astimezone(timezone.utc)


def freshness(value, now, label):
    """Return (ok, problem). Fresh means parsed, not future, <=72h old."""
    parsed = parse_timestamp(value)
    if parsed is None:
        return False, f"{label} timestamp missing, unparseable, or has no timezone"
    age_hours = (now - parsed).total_seconds() / 3600
    if age_hours < -0.25:
        return False, f"{label} timestamp is in the future"
    if age_hours > FRESH_HOURS:
        return False, (f"{label} record is stale ({age_hours:.0f}h old, "
                       f"limit {FRESH_HOURS}h): re-verify for this payment")
    return True, None


def _named_person(value):
    return isinstance(value, str) and len(norm_identity(value)) >= 2


# ---------------------------------------------------------------- register
def _chain_hash(prev, entry):
    canonical = json.dumps({k: v for k, v in entry.items() if k != "chain"},
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{prev}|{canonical}".encode()).hexdigest()


def new_register(salt=None):
    return {"version": 1, "salt": salt or secrets.token_hex(16),
            "suppliers": [], "audit": []}


def register_problem(register):
    """Return a problem string if register structure is malformed."""
    if not isinstance(register, dict):
        return "register is not a JSON object"
    if not isinstance(register.get("salt"), str) or not register["salt"]:
        return "register salt missing or not a string"
    if not isinstance(register.get("suppliers"), list):
        return "register suppliers missing or not a list"
    if not isinstance(register.get("audit", []), list):
        return "register audit log is not a list"
    for entry in register.get("audit", []):
        if not isinstance(entry, dict):
            return "register audit entry is not an object"
    for sup in register["suppliers"]:
        if not isinstance(sup, dict):
            return "supplier entry is not an object"
        for field in ("name", "name_norm", "account_hash",
                      "sort_masked", "account_masked"):
            if not isinstance(sup.get(field), str) or not sup[field]:
                return f"supplier entry missing {field}"
        if not isinstance(sup.get("domains", []), list):
            return "supplier domains is not a list"
    return None


def load_register(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"register unreadable: {exc}") from exc
    problem = register_problem(data)
    if problem:
        raise ValueError(f"malformed register: {problem}")
    return data


def save_register(path, register):
    Path(path).write_text(json.dumps(register, indent=2) + "\n", encoding="utf-8")


def suppliers_digest(register):
    canonical = json.dumps(register.get("suppliers", []),
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(
        f"{register.get('salt', '')}|{canonical}".encode()).hexdigest()


def _audit(register, action, detail):
    prev = register["audit"][-1]["chain"] if register["audit"] else "GENESIS"
    entry = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "action": action, "detail": detail, "prev": prev,
             "suppliers_digest": suppliers_digest(register)}
    entry["chain"] = _chain_hash(prev, entry)
    register["audit"].append(entry)
    return entry


def verify_chain(register):
    problem = register_problem(register)
    if problem:
        return False, f"malformed register: {problem}"
    suppliers = register.get("suppliers", [])
    audit = register.get("audit", [])
    norms = [s.get("name_norm") for s in suppliers if isinstance(s, dict)]
    if len(norms) != len(suppliers) or len(set(norms)) != len(norms):
        return False, "supplier entries malformed or duplicated by name"
    if suppliers and not audit:
        return False, "suppliers present but audit log is empty"
    prev = "GENESIS"
    for entry in audit:
        if entry.get("prev") != prev:
            return False, "audit chain prev link broken"
        if entry.get("chain") != _chain_hash(prev, entry):
            return False, "audit chain hash mismatch: register was edited"
        if "suppliers_digest" not in entry:
            return False, ("audit entry has no suppliers digest: register "
                           "predates chain-covered suppliers, re-register")
        prev = entry["chain"]
    if audit and audit[-1].get("suppliers_digest") != suppliers_digest(register):
        return False, ("supplier entries do not match the audit chain: "
                       "register was edited outside register-add")
    return True, f"audit chain intact, {len(audit)} entries"


def register_add(register, name, sort_code, account, domains=None, phone=None,
                 account_name=None, weight_rows=None, allow_unchecked=False,
                 reason=None, verified_by=None, approved_by=None):
    if not str(name or "").strip() or not norm_name(name):
        raise ValueError("supplier name is required")
    if not _named_person(verified_by):
        raise ValueError("verified_by must name who verified these details")
    for domain in domains or []:
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?"
                            r"(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+",
                            str(domain).lower().strip()):
            raise ValueError(f"invalid supplier domain: {domain}")
    if phone:
        digits = re.sub(r"\D", "", str(phone))
        if not 10 <= len(digits) <= 15:
            raise ValueError("pre-held phone must be 10 to 15 digits")
    sort6, acct8, notes = normalize_bank(sort_code, account)
    mod = modulus_check(sort6, acct8, weight_rows)
    if mod["status"] == "fail":
        raise ValueError(f"modulus check failed ({mod['detail']}); "
                         "do not register details that cannot be right")
    if mod["status"] == "unknown" and not allow_unchecked:
        raise ValueError("modulus unknown for this sort code; load the "
                         "official weight table, or pass allow_unchecked "
                         "with a recorded reason after manual verification")
    if mod["status"] == "unknown" and not reason:
        raise ValueError("allow_unchecked requires a reason")
    existing = next((x for x in register["suppliers"]
                     if x["name_norm"] == norm_name(name)), None)
    salt = register["salt"]
    ph, _ = phone_hash(salt, phone) if phone else (None, None)
    supplier = {
        "name": name,
        "name_norm": norm_name(name),
        "account_name": account_name or name,
        "sort_masked": mask_sort(sort6),
        "account_masked": mask_account(acct8),
        "account_hash": account_hash(salt, sort6, acct8),
        "domains": sorted({d.lower().strip() for d in (domains or []) if d}),
        "phone_masked": mask_phone(phone) if phone else None,
        "phone_hash": ph,
        "modulus_at_registration": mod["status"],
        "unchecked_reason": reason if mod["status"] == "unknown" else None,
        "verified_by": verified_by,
        "registered_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "status": "active",
    }
    if existing is not None:
        # Overwriting a pre-held entry is itself a bank-detail change:
        # it needs a second person, distinct from the verifier.
        if not _named_person(approved_by):
            raise ValueError("overwriting an existing supplier requires "
                             "approved_by naming a second approver")
        if norm_identity(approved_by) == norm_identity(verified_by):
            raise ValueError("approved_by must be a different person "
                             "from verified_by")
        supplier["approved_by"] = approved_by
    register["suppliers"] = [s for s in register["suppliers"]
                             if s["name_norm"] != supplier["name_norm"]]
    register["suppliers"].append(supplier)
    _audit(register, "register_add",
           f"{name} {supplier['sort_masked']} {supplier['account_masked']} "
           f"modulus={mod['status']}"
           + (f" overwrite approved_by={approved_by}" if existing else ""))
    return supplier, notes


def find_supplier(register, name):
    """Exact normalised-name match only.

    Containment matching would let "Acme" inherit "Acme Logistics"
    bank details; a near name is an unknown supplier, never a match.
    Legal suffixes and punctuation are normalised away first, so
    "Acme Supplies Limited" still matches "Acme Supplies Ltd".
    """
    target = norm_name(name)
    if not target:
        return None
    for s in register.get("suppliers", []):
        if isinstance(s, dict) and s.get("name_norm") == target:
            return s
    return None


# ---------------------------------------------------------------- email
CONFUSABLES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s",
                             "@": "a"})


def _fold_domain(domain):
    d = (domain or "").lower().strip().rstrip(".")
    try:
        d = d.encode("ascii").decode("idna") if d.startswith("xn--") else d
    except (UnicodeError, ValueError):
        pass
    d = d.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return d.translate(CONFUSABLES)


def levenshtein(a, b):
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def parse_sender(address):
    """Return (domain, problem). Exactly one mailbox, properly parsed.

    Display names are ignored; the mailbox inside <...> is what counts,
    so a display name containing a trusted address cannot smuggle a
    different sender past the domain check.
    """
    if not address or not str(address).strip():
        return None, None
    pairs = [(name, addr) for name, addr in getaddresses([str(address)])
             if addr]
    if len(pairs) != 1:
        return None, "sender header does not contain exactly one mailbox"
    addr = pairs[0][1].strip()
    m = re.fullmatch(r"[^@\s<>]+@([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
                     r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+)", addr)
    if not m:
        return None, f"sender address is not a valid mailbox: {addr}"
    return m.group(1).lower().rstrip("."), None


def domain_of(address):
    return parse_sender(address)[0]


def parse_eml(path):
    msg = email.message_from_bytes(Path(path).read_bytes(),
                                   policy=policy.default)
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    body += part.get_content()
                except Exception:
                    pass
    else:
        try:
            body = msg.get_content()
        except Exception:
            body = ""
    return {"from": str(msg.get("From", "")),
            "reply_to": str(msg.get("Reply-To", "")),
            "subject": str(msg.get("Subject", "")),
            "auth_results": str(msg.get("Authentication-Results", "")),
            "body": body if isinstance(body, str) else ""}


PRESSURE = [
    (r"\b(urgent|immediately|today only|within the hour|asap)\b", "urgency pressure"),
    (r"\b(do not (call|tell|mention)|keep (this|it) (quiet|confidential|between us)|secret)\b",
     "secrecy instruction"),
    (r"\b(new bank|changed (our )?bank|updated (bank|payment) details|bank details have changed)\b",
     "bank-change claim in message"),
    (r"\b(ignore (the )?(previous|old) (invoice|details)|disregard)\b",
     "instruction to ignore previous details"),
]


def pressure_markers(text):
    found = []
    low = (text or "").lower()
    for pattern, label in PRESSURE:
        if re.search(pattern, low):
            found.append(label)
    return found


# ---------------------------------------------------------------- pdf
def pdf_markers(path):
    """Lightweight PDF inspection: text markers and structural flags.

    Not a PDF parser and not malware analysis. Extracts literal strings
    and FlateDecode stream text, producer/creator metadata, incremental
    update count and active-content keys.
    """
    raw = Path(path).read_bytes()
    flags = []
    if not raw.startswith(b"%PDF"):
        return ["file is not a PDF"], "", {}
    if raw.count(b"%%EOF") > 1:
        flags.append("incremental updates present (edited after creation)")
    for key, label in ((b"/JavaScript", "embedded JavaScript"),
                       (b"/OpenAction", "auto-open action"),
                       (b"/Launch", "launch action"),
                       (b"/EmbeddedFile", "embedded file")):
        if key in raw:
            flags.append(label)
    meta = {}
    for key in (b"Producer", b"Creator"):
        m = re.search(rb"/" + key + rb"\s*\(([^)]{1,80})\)", raw)
        if m:
            meta[key.decode()] = m.group(1).decode("utf-8", "replace")
    texts = [s.decode("utf-8", "replace")
             for s in re.findall(rb"\(([^()]{3,200})\)", raw)]
    for stream in re.findall(rb"stream\r?\n(.*?)endstream", raw, re.S):
        try:
            inflated = zlib.decompress(stream.strip())
        except zlib.error:
            continue
        texts += [s.decode("utf-8", "replace")
                  for s in re.findall(rb"\(([^()]{3,200})\)", inflated)]
        texts.append(inflated.decode("utf-8", "replace"))
    text = " ".join(texts)
    return flags, text, meta


# ---------------------------------------------------------------- history
def payment_fingerprint(supplier_norm, invoice, amount, currency):
    cents = amount_cents(amount)
    raw = (f"{norm_name(supplier_norm)}|{norm_invoice(invoice)}|"
           f"{cents}|{str(currency).upper()}")
    return hashlib.sha256(raw.encode()).hexdigest()


class HistoryMissing(ValueError):
    """The named history file does not exist.

    A typo'd path must never read as an explicitly empty history:
    that would silently disable duplicate checks and pay.
    """


def init_history(path):
    """Create an explicitly empty paid-history file.

    Refuses to overwrite, and refuses a missing parent directory
    rather than creating directories or failing later at record time.
    """
    target = Path(path)
    if target.exists():
        raise ValueError("history already exists; refusing to overwrite")
    if not target.parent.is_dir():
        raise ValueError(
            f"history parent directory does not exist: {target.parent}")
    try:
        with open(target, "x", encoding="utf-8"):
            pass
    except OSError as exc:
        raise ValueError(f"history cannot be created: {exc}") from exc
    return target


def load_history(path):
    rows = []
    if not path:
        return rows
    if not Path(path).exists():
        raise HistoryMissing(
            f"paid history file does not exist: {path}; create it "
            "explicitly with init-history if this is a new history")
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"history unreadable: {exc}") from exc
    for line in text.splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"history line is not valid JSON: {exc}") from exc
    return rows


# ---------------------------------------------------------------- gate
def evaluate(payment, register, history=None, weight_rows=None, now=None,
             eml=None, pdf_path=None, history_hold=None):
    """Return verdict dict. Payment is operator-entered data.

    Fail closed on source: only an explicit source="operator" record may
    carry callback / CoP evidence. Missing, unknown, webhook, form, email
    or any other source has operator-only fields stripped. Internal
    _eml/_pdf_path keys inside the payment JSON are always ignored; the
    CLI passes the original message and PDF as separate arguments.
    """
    history_missing = history is None
    history = history or []
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    p = dict(payment) if isinstance(payment, dict) else {}
    stripped = []
    for field in ("_eml", "_pdf_path"):
        if field in p:
            stripped.append(field)
            del p[field]
    if str(p.get("source", "")).strip().lower() != "operator":
        for field in OPERATOR_FIELDS:
            if field in p:
                stripped.append(field)
                del p[field]

    evidence, holds, blocks = [], [], []
    if stripped:
        evidence.append("stripped operator-only fields from non-operator "
                        f"submission: {', '.join(stripped)}")

    supplier_name = p.get("supplier", "")
    supplier = (find_supplier(register, supplier_name)
                if isinstance(register, dict) else None)
    amount = p.get("amount")
    cents = amount_cents(amount)
    currency = str(p.get("currency", "GBP")).upper()
    invoice = p.get("invoice_no", "")

    if history_missing:
        holds.append(history_hold or
                     "paid history not supplied: duplicate and amount "
                     "anomaly checks cannot run; pass the history file "
                     "(an explicitly initialised empty history is fine, "
                     "a missing one is not)")
    if register is None:
        blocks.append("no supplier register supplied")
    else:
        chain_ok, chain_detail = verify_chain(register)
        if not chain_ok:
            blocks.append(f"register integrity failure: {chain_detail}")
    if cents is None:
        blocks.append("amount missing, not a finite positive number, "
                      "sub-penny, or over the cap")
    if not str(invoice).strip():
        holds.append("no invoice number: cannot fingerprint for duplicates")
    if currency != "GBP":
        holds.append(f"currency {currency}: this gate is built for UK GBP "
                     "sort-code payments; verify through your bank process")

    try:
        sort6, acct8, notes = normalize_bank(p.get("sort_code"), p.get("account"))
    except ValueError as exc:
        return _verdict("DO-NOT-PAY", blocks + [f"bank details unusable: {exc}"],
                        holds, evidence, p)
    evidence += notes
    masked = f"{mask_sort(sort6)} {mask_account(acct8)}"
    mod = modulus_check(sort6, acct8, weight_rows)
    evidence.append(f"modulus {mod['status']}: {mod['detail']} ({masked})")
    if mod["status"] == "fail":
        blocks.append("modulus check failed: these details cannot be a "
                      "valid account at this sort code; likely typo or "
                      "fabricated details")
    elif mod["status"] == "unknown":
        # Unknown never pays, even on a register match or a verified
        # change: load the official table so the number can be checked.
        holds.append("modulus unknown for this sort code: load the "
                     "current Vocalink weight table; unknown never pays")

    salt = register.get("salt", "") if isinstance(register, dict) else ""
    if not isinstance(salt, str):
        salt = ""
    this_hash = account_hash(salt, sort6, acct8) if salt else None
    register_match = bool(supplier and supplier.get("account_hash") == this_hash)
    bank_change = bool(supplier and not register_match)

    if not supplier:
        holds.append("supplier not in pre-held register: register them "
                     "from independently verified details before any PAY; "
                     "a first payment is never verified by its own request")
    elif supplier.get("status", "active") != "active":
        blocks.append(f"supplier {supplier['name']} is not active in the "
                      "register")
    elif register_match:
        evidence.append(f"bank details match pre-held register for "
                        f"{supplier['name']} ({supplier['sort_masked']} "
                        f"{supplier['account_masked']})")
    else:
        holds.append(f"BANK DETAIL CHANGE for {supplier['name']}: payment "
                     f"details {masked} differ from pre-held "
                     f"{supplier['sort_masked']} {supplier['account_masked']}")

    # ---- email identity
    eml = eml or {}
    from_domain, from_problem = parse_sender(p.get("from") or eml.get("from"))
    reply_domain, reply_problem = parse_sender(
        p.get("reply_to") or eml.get("reply_to"))
    if from_problem:
        holds.append(f"sender cannot be verified: {from_problem}")
    if reply_problem:
        holds.append(f"Reply-To cannot be verified: {reply_problem}")
    known_domains = supplier["domains"] if supplier else []
    if from_domain and known_domains:
        if from_domain in known_domains:
            evidence.append(f"sender domain {from_domain} matches register")
        else:
            folded = _fold_domain(from_domain)
            lookalike = [d for d in known_domains
                         if _fold_domain(d) == folded
                         or levenshtein(folded, _fold_domain(d)) <= 2]
            if lookalike:
                blocks.append(f"lookalike sender domain {from_domain} "
                              f"resembles registered {lookalike[0]}")
            else:
                holds.append(f"sender domain {from_domain} is not a "
                             f"registered domain for this supplier")
    elif from_domain and supplier and not known_domains:
        holds.append("supplier register entry has no domains: sender "
                     "identity cannot be checked")
    if reply_domain and from_domain and reply_domain != from_domain:
        if known_domains and reply_domain not in known_domains:
            holds.append(f"Reply-To domain {reply_domain} differs from "
                         f"sender {from_domain} and is not registered")
        else:
            evidence.append(f"Reply-To domain {reply_domain} differs from "
                            f"sender; registered, noted")
    if eml.get("auth_results"):
        evidence.append("Authentication-Results present but not trusted "
                        "by this tool; sender binding comes from the "
                        "register and callback, not headers")

    # ---- pressure / pdf markers
    text_blob = " ".join(str(p.get(k, "")) for k in
                         ("message", "subject")) + " " + eml.get("body", "")
    markers = pressure_markers(text_blob)
    pdf_flags, pdf_text, pdf_meta = [], "", {}
    if pdf_path:
        pdf_flags, pdf_text, pdf_meta = pdf_markers(pdf_path)
        markers += pressure_markers(pdf_text)
        for flag in pdf_flags:
            if "JavaScript" in flag or "launch" in flag:
                blocks.append(f"invoice PDF: {flag}")
            else:
                holds.append(f"invoice PDF: {flag}")
        if pdf_meta:
            evidence.append(f"invoice PDF metadata: {pdf_meta}")
        printed = re.findall(r"\b(\d{2})[- ](\d{2})[- ](\d{2})\b", pdf_text)
        printed_accts = re.findall(r"\b(\d{8})\b", pdf_text)
        if printed and "".join(printed[0]) != sort6:
            holds.append("sort code printed on invoice PDF differs from "
                         "payment details")
        if printed_accts and acct8 not in printed_accts:
            holds.append("account number printed on invoice PDF does not "
                         "include the payment account")
    markers = sorted(set(markers))
    if markers:
        evidence.append(f"message markers: {', '.join(markers)}")
    if bank_change and any("secrecy" in m or "ignore" in m for m in markers):
        blocks.append("bank change combined with secrecy/ignore-previous "
                      "instruction: classic invoice fraud pattern")
    elif bank_change and markers:
        holds.append("bank change arrived with pressure markers: "
                     + ", ".join(markers))

    # ---- duplicates and amount anomaly (checked even for unknown
    # suppliers, and recomputed from row fields, never trusting a
    # stored fingerprint alone)
    this_norm = norm_name(supplier["name"] if supplier else supplier_name)
    if str(invoice).strip() and cents is not None:
        for row in history:
            if not isinstance(row, dict):
                holds.append("history contains a malformed row: duplicate "
                             "check cannot be trusted")
                continue
            row_norm = norm_name(row.get("supplier_norm")
                                 or row.get("supplier") or "")
            if not row_norm or row_norm != this_norm:
                continue
            if norm_invoice(row.get("invoice_no", "")) != norm_invoice(invoice):
                continue
            row_cents = amount_cents(row.get("amount"))
            if row_cents is None:
                holds.append("paid history row for this invoice has an "
                             "invalid amount: duplicate check cannot be "
                             "trusted")
            elif row_cents == cents and \
                    str(row.get("currency", "GBP")).upper() == currency:
                blocks.append("exact duplicate: same supplier, invoice, "
                              "amount and currency already paid")
            else:
                holds.append("invoice number already paid at a different "
                             "amount or currency: possible amended or "
                             "duplicate invoice")
    if supplier and cents is not None:
        past = [amount_cents(r.get("amount")) for r in history
                if isinstance(r, dict)
                and norm_name(r.get("supplier_norm") or r.get("supplier") or "")
                == this_norm]
        past = [c for c in past if c]
        if len(past) >= 3:
            median = statistics.median(past)
            if median > 0 and cents > 3 * median:
                holds.append(f"amount {cents / 100:.2f} is over 3x the "
                             f"supplier median {median / 100:.2f}")

    # ---- CoP human record: hash-bound only, name compared, fresh
    cop = p.get("cop") if isinstance(p.get("cop"), dict) else {}
    if p.get("cop") and not cop:
        holds.append("CoP record is not an object: not evidence")
    cop_ok = False
    if cop:
        result = str(cop.get("result", "")).lower()
        expected_name = norm_name(
            (supplier or {}).get("account_name")
            or (supplier or {}).get("name") or p.get("account_name") or "")
        cop_name = norm_name(cop.get("account_name") or "")
        fresh, stale = freshness(cop.get("recorded_at"), now, "CoP")
        if not _named_person(cop.get("recorded_by")):
            holds.append("CoP record lacks who recorded it: not evidence")
        elif not fresh:
            holds.append(stale)
        elif cop.get("account_hash") != this_hash:
            # Masked digits are display only and collide; hash or nothing.
            holds.append("CoP record is not hash-bound to the account "
                         "being paid: re-run CoP on these exact details "
                         "and record the account_hash")
        elif result == "match":
            if not cop_name:
                holds.append("CoP match record lacks the account name "
                             "checked: record account_name")
            elif expected_name and cop_name != expected_name:
                holds.append("CoP account name does not match the "
                             "registered account name: confirm the exact "
                             "name on a pre-held number")
            else:
                cop_ok = True
                evidence.append(
                    f"Confirmation of Payee match for the registered "
                    f"account name recorded by {cop['recorded_by']} at "
                    f"{cop['recorded_at']}")
        elif result in ("close", "close-match", "partial"):
            holds.append("CoP close match: confirm the exact account name "
                         "with the supplier on a pre-held number")
        elif result in ("no-match", "nomatch", "no"):
            blocks.append("Confirmation of Payee no-match recorded: the "
                          "account name does not match these details")
        elif result == "unavailable":
            holds.append("CoP unavailable for this account: extra manual "
                         "verification required")
        else:
            holds.append(f"CoP result '{result}' not recognised")

    # ---- bank change verification: callback bound to this payment
    callback = p.get("callback") if isinstance(p.get("callback"), dict) else {}
    if p.get("callback") and not callback:
        holds.append("callback record is not an object: not evidence")
    callback_ok = False
    if bank_change:
        if not supplier.get("phone_hash"):
            holds.append("no pre-held phone number in the register for "
                         "this supplier: a bank change cannot be "
                         "callback-verified; re-register the supplier "
                         "from independently verified details first")
        elif callback:
            cb_phone = callback.get("number_called", "")
            cb_hash, _ = phone_hash(salt, cb_phone) if cb_phone else (None, None)
            fresh, stale = freshness(callback.get("verified_at"), now,
                                     "callback")
            bound_problems = []
            if callback.get("account_hash") != this_hash:
                bound_problems.append("account_hash does not match the "
                                      "account being paid")
            if norm_invoice(callback.get("invoice_no", "")) != \
                    norm_invoice(invoice):
                bound_problems.append("invoice_no does not match this "
                                      "invoice")
            if amount_cents(callback.get("amount")) != cents:
                bound_problems.append("amount does not match this payment")
            if str(callback.get("currency", "GBP")).upper() != currency:
                bound_problems.append("currency does not match this payment")
            if callback.get("supplier") and \
                    norm_name(callback["supplier"]) != this_norm:
                bound_problems.append("supplier does not match")
            if not cb_phone:
                holds.append("callback record lacks the number called")
            elif cb_hash != supplier["phone_hash"]:
                blocks.append("callback number is not the pre-held number "
                              "for this supplier: a number supplied with "
                              "the change request proves nothing")
            elif callback.get("number_source") != "preheld":
                holds.append("callback must state number_source=preheld: "
                             "the number held before the request arrived")
            elif not _named_person(callback.get("verified_by")):
                holds.append("callback record lacks the named verifier")
            elif not fresh:
                holds.append(stale)
            elif callback.get("confirmed_change") is not True:
                holds.append("callback must record confirmed_change as "
                             "explicit true, not a truthy value")
            elif bound_problems:
                holds.append("callback is not bound to this payment: "
                             + "; ".join(bound_problems))
            else:
                callback_ok = True
                evidence.append(
                    f"bank change confirmed for this invoice and amount "
                    f"by callback to pre-held number "
                    f"{supplier['phone_masked']} by "
                    f"{callback['verified_by']} at "
                    f"{callback['verified_at']}")
        if not callback_ok and not blocks:
            holds.append("bank change needs a fresh callback to the "
                         "pre-held number, bound to this account, "
                         "invoice and amount, plus a CoP match before PAY")
        if callback_ok and not cop_ok:
            holds.append("bank change callback done but CoP match on the "
                         "new details is still required")
        if callback_ok and cop_ok:
            # Verification through pre-held channels answers the
            # pressure markers too; secrecy/ignore instructions above
            # still block and are never cleared here.
            holds = [h for h in holds
                     if not h.startswith("BANK DETAIL CHANGE")
                     and not h.startswith("bank change arrived with "
                                          "pressure")]
            evidence.append("bank change fully verified: pre-held callback "
                            "plus CoP match; update the register after "
                            "payment, with a second person approving")

    if blocks:
        verdict = "DO-NOT-PAY"
    elif holds:
        verdict = "HOLD"
    else:
        verdict = "PAY"
    result = _verdict(verdict, blocks, holds, evidence, p)
    result["masked"] = masked
    result["modulus"] = mod["status"]
    if str(invoice).strip() and cents is not None:
        result["fingerprint"] = payment_fingerprint(
            this_norm, invoice, amount, currency)
        result["history_row"] = {
            "supplier_norm": this_norm, "invoice_no": invoice,
            "amount": cents / 100, "currency": currency,
            "fingerprint": result["fingerprint"],
            "account_hash": this_hash,
            "account_masked": mask_account(acct8),
            "verdict": verdict,
            "at": now.isoformat(timespec="seconds")}
    return result


def _verdict(verdict, blocks, holds, evidence, payment):
    next_step = {
        "PAY": "Pay the registered details. Record the payment in history.",
        "HOLD": "Do not pay yet. Clear each hold, then re-run the gate.",
        "DO-NOT-PAY": "Do not pay. Escalate to the owner, preserve the "
                      "message and invoice, and contact the supplier only "
                      "on the pre-held number.",
    }[verdict]
    return {"verdict": verdict, "exit_code": EXIT[verdict],
            "supplier": payment.get("supplier"),
            "invoice_no": payment.get("invoice_no"),
            "amount": payment.get("amount"),
            "blocks": blocks, "holds": holds, "evidence": evidence,
            "next_step": next_step}


# ---------------------------------------------------------------- csv / batch / report
_CSV_ALIASES = {
    "supplier": ("supplier", "supplier_name", "contact", "contact_name",
                 "contactname", "payee", "vendor", "vendor_name", "name"),
    "invoice_no": ("invoice_no", "invoice", "invoice_number",
                   "invoicenumber", "bill_no", "bill_number", "reference",
                   "ref", "number"),
    "amount": ("amount", "total", "gross", "gross_amount", "amount_due",
               "balance", "value"),
    "currency": ("currency", "currency_code"),
    "sort_code": ("sort_code", "sortcode", "sort"),
    "account": ("account", "account_number", "accountnumber",
                "bank_account", "bank_account_number", "bankaccountnumber"),
    "account_name": ("account_name", "bank_account_name"),
    "domain": ("domain", "domains", "email_domain"),
    "phone": ("phone", "telephone", "callback_number", "contact_phone"),
    "from": ("from", "email", "sender", "supplier_email", "contact_email"),
    "reply_to": ("reply_to", "replyto"),
    "message": ("message", "notes", "description", "memo"),
    "verified_by": ("verified_by", "verifiedby"),
    "approved_by": ("approved_by", "approvedby"),
}


def _csv_key(header):
    return re.sub(r"[^a-z0-9]+", "_", str(header or "").strip().lower()).strip("_")


def read_csv_rows(path):
    """Read a CSV export (Excel/Xero/QuickBooks style) as dict rows.

    Headers are normalised (case, spaces, punctuation) so exports do
    not need renaming first. Blank rows are skipped. Values stripped.
    """
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValueError(f"csv unreadable: {exc}") from exc
    reader = csv.DictReader(text.splitlines())
    if not reader.fieldnames:
        raise ValueError("csv has no header row")
    rows = []
    for raw in reader:
        row = {}
        for key, value in raw.items():
            if key is None:
                continue
            row[_csv_key(key)] = str(value).strip() if value is not None else ""
        if any(row.values()):
            rows.append(row)
    return rows


def _row_field(row, field):
    for alias in _CSV_ALIASES[field]:
        if row.get(alias):
            return row[alias]
    return ""


def _split_bank(sort_code, account):
    """Accept separate sort/account or one combined 14-digit field."""
    sort_digits = re.sub(r"\D", "", str(sort_code or ""))
    acct_digits = re.sub(r"\D", "", str(account or ""))
    if not sort_digits and len(acct_digits) == 14:
        return acct_digits[:6], acct_digits[6:]
    return sort_code, account


def import_suppliers_csv(register, path, verified_by=None, approved_by=None,
                         weight_rows=None, allow_unchecked=False, reason=None):
    """Import suppliers from CSV atomically.

    Every row must register cleanly or nothing is imported: a half
    imported register is a trust anchor nobody can reason about.
    Returns (imported_count, [row errors]). On error the register
    passed in is left untouched.
    """
    rows = read_csv_rows(path)
    if not rows:
        return 0, ["csv contains no supplier rows"]
    trial = copy.deepcopy(register)
    errors = []
    for i, row in enumerate(rows, start=2):  # row 1 is the header
        sort_code, account = _split_bank(_row_field(row, "sort_code"),
                                         _row_field(row, "account"))
        domains = [d.strip() for d in re.split(r"[;,]", _row_field(row, "domain"))
                   if d.strip()]
        try:
            register_add(
                trial, _row_field(row, "supplier"), sort_code, account,
                domains=domains, phone=_row_field(row, "phone") or None,
                account_name=_row_field(row, "account_name") or None,
                weight_rows=weight_rows, allow_unchecked=allow_unchecked,
                reason=reason,
                verified_by=_row_field(row, "verified_by") or verified_by,
                approved_by=_row_field(row, "approved_by") or approved_by)
        except ValueError as exc:
            errors.append(f"row {i}: {exc}")
    if errors:
        return 0, errors
    register.clear()
    register.update(trial)
    return len(rows), []


def payments_from_csv(path):
    """Map a payments/bills CSV export to payment dicts.

    Source is csv-import, never operator: a spreadsheet row cannot
    carry callback or CoP evidence. Bank changes in a batch HOLD
    until verified through the single-payment procedure.
    """
    payments = []
    for row in read_csv_rows(path):
        sort_code, account = _split_bank(_row_field(row, "sort_code"),
                                         _row_field(row, "account"))
        amount = _row_field(row, "amount").replace("£", "").strip()
        payment = {"source": "csv-import",
                   "supplier": _row_field(row, "supplier"),
                   "invoice_no": _row_field(row, "invoice_no"),
                   "amount": amount,
                   "currency": (_row_field(row, "currency") or "GBP").upper(),
                   "sort_code": sort_code, "account": account}
        for field in ("from", "reply_to", "message"):
            if _row_field(row, field):
                payment[field] = _row_field(row, field)
        payments.append(payment)
    return payments


def evaluate_batch(payments, register, history=None, weight_rows=None,
                   now=None, record=False, history_hold=None):
    """Evaluate payments in order.

    With record=True each PAY joins the in-memory history at once, so
    the same invoice twice in one payment run blocks on the second
    occurrence instead of paying twice.
    """
    working = list(history) if history is not None else None
    results = []
    for payment in payments:
        result = evaluate(payment, register, working, weight_rows,
                          now=now, history_hold=history_hold)
        results.append(result)
        if record and result["verdict"] == "PAY" \
                and working is not None and "history_row" in result:
            working.append(result["history_row"])
    return results


def render_html_report(results, title="Supplier Payment Gate report"):
    """Self-contained HTML report. Masked details only, all escaped."""
    counts = {v: sum(1 for r in results if r["verdict"] == v)
              for v in ("PAY", "HOLD", "DO-NOT-PAY")}
    colour = {"PAY": "#137333", "HOLD": "#b06000", "DO-NOT-PAY": "#a50e0e"}
    rows = []
    for r in results:
        items = "".join(
            f"<li><strong>{label}:</strong> {html.escape(str(item))}</li>"
            for label, group in (("Block", r["blocks"]), ("Hold", r["holds"]),
                                 ("Evidence", r["evidence"]))
            for item in group)
        rows.append(
            "<tr>"
            f"<td><span style=\"color:{colour[r['verdict']]};font-weight:700\">"
            f"{html.escape(r['verdict'])}</span></td>"
            f"<td>{html.escape(str(r.get('supplier') or ''))}</td>"
            f"<td>{html.escape(str(r.get('invoice_no') or ''))}</td>"
            f"<td>{html.escape(str(r.get('amount') or ''))}</td>"
            f"<td>{html.escape(str(r.get('masked') or ''))}</td>"
            f"<td><ul>{items}</ul><p>{html.escape(r['next_step'])}</p></td>"
            "</tr>")
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#111}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;
padding:.5rem;text-align:left;vertical-align:top}}ul{{margin:0;padding-left:1rem}}
</style></head><body>
<h1>{html.escape(title)}</h1>
<p>Generated {generated} UTC. PAY {counts['PAY']} · HOLD {counts['HOLD']} ·
DO-NOT-PAY {counts['DO-NOT-PAY']}. Bank details are masked; this report
never contains a full account number.</p>
<table><thead><tr><th>Verdict</th><th>Supplier</th><th>Invoice</th>
<th>Amount</th><th>Details</th><th>Why / next step</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<p>Local check only. Confirmation of Payee and callback records are human
evidence entered by the operator; this tool cannot check the human told
the truth. Unknown never pays.</p>
</body></html>
"""


def _record_preflight(history_path):
    """Error string if recording would fail, else None. Checked before
    any verdict is printed, so a PAY is never shown then lost."""
    target = Path(history_path)
    if not target.parent.is_dir():
        return (f"--record history parent directory does not exist: "
                f"{target.parent}")
    if not target.is_file():
        return (f"--record history file does not exist: {history_path}; "
                "create it explicitly with init-history first")
    try:
        with open(target, "a", encoding="utf-8"):
            pass
    except OSError as exc:
        return f"--record history is not appendable: {exc}"
    return None


def run_demo(directory):
    """One-command demo with fictional data. Returns (results, paths).

    Creates register, history, payments.csv and report.html in the
    directory and runs four scenarios: PAY, bank-change HOLD,
    duplicate DO-NOT-PAY, lookalike-domain DO-NOT-PAY.
    """
    target = Path(directory)
    if target.exists() and any(target.iterdir()):
        raise ValueError(f"demo directory is not empty: {target}; "
                         "choose a new directory")
    target.mkdir(parents=True, exist_ok=True)
    register = new_register()
    register_add(register, "Acme Supplies Ltd", "08-99-99", "66374958",
                 domains=["acme.example.co.uk"], phone="020 7946 0958",
                 verified_by="Demo Operator")
    register_path = target / "register.json"
    history_path = target / "history.jsonl"
    save_register(register_path, register)
    init_history(history_path)
    base = {"source": "operator", "supplier": "Acme Supplies Ltd",
            "invoice_no": "INV-DEMO-1", "amount": 480.0, "currency": "GBP",
            "sort_code": "08-99-99", "account": "66374958",
            "from": "accounts@acme.example.co.uk"}
    scenarios = [
        dict(base),
        dict(base, invoice_no="INV-DEMO-2", sort_code="10-79-99",
             account="88837491",
             message="Urgent, new bank details, pay today"),
        dict(base),
        dict(base, invoice_no="INV-DEMO-3",
             **{"from": "accounts@acrne.example.co.uk"}),
    ]
    results = evaluate_batch(scenarios, register, [], record=True)
    with open(history_path, "a", encoding="utf-8") as fh:
        for r in results:
            if r["verdict"] == "PAY" and "history_row" in r:
                fh.write(json.dumps(r["history_row"]) + "\n")
    csv_path = target / "payments.csv"
    csv_path.write_text(
        "supplier,invoice_no,amount,currency,sort_code,account,from\n"
        "Acme Supplies Ltd,INV-DEMO-4,480.00,GBP,08-99-99,66374958,"
        "accounts@acme.example.co.uk\n", encoding="utf-8")
    report_path = target / "report.html"
    report_path.write_text(render_html_report(results, "Demo report"),
                           encoding="utf-8")
    return results, {"register": register_path, "history": history_path,
                     "payments_csv": csv_path, "report": report_path}



# ---------------------------------------------------------------- cli
def _print_result(result):
    print(f"{result['verdict']}  supplier={result.get('supplier')} "
          f"invoice={result.get('invoice_no')} amount={result.get('amount')} "
          f"details={result.get('masked', '')}")
    for label, items in (("BLOCK", result["blocks"]),
                         ("HOLD", result["holds"]),
                         ("EVIDENCE", result["evidence"])):
        for item in items:
            print(f"  {label}: {item}")
    print(f"  NEXT: {result['next_step']}")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="supplier-payment-gate",
                                     description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-register", help="create an empty register")
    p_init.add_argument("register")
    p_init.add_argument("--salt", help="fixed salt (tests only)")

    p_hist = sub.add_parser(
        "init-history",
        help="create an explicitly empty paid-history file")
    p_hist.add_argument("history")

    p_add = sub.add_parser("register-add", help="add/update a supplier")
    p_add.add_argument("register")
    p_add.add_argument("--name", required=True)
    p_add.add_argument("--sort-code", required=True)
    p_add.add_argument("--account", required=True)
    p_add.add_argument("--account-name")
    p_add.add_argument("--domain", action="append", default=[])
    p_add.add_argument("--phone", help="pre-held callback number")
    p_add.add_argument("--weights", help="official valacdos.txt path")
    p_add.add_argument("--allow-unchecked", action="store_true")
    p_add.add_argument("--reason")
    p_add.add_argument("--verified-by")
    p_add.add_argument("--approved-by",
                       help="second approver, required to overwrite "
                            "an existing supplier, must differ from "
                            "--verified-by")

    p_hash = sub.add_parser(
        "account-hash",
        help="print the account_hash to bind callback/CoP records to")
    p_hash.add_argument("register")
    p_hash.add_argument("--sort-code", required=True)
    p_hash.add_argument("--account", required=True)

    p_list = sub.add_parser("register-list", help="list masked suppliers")
    p_list.add_argument("register")

    p_verify = sub.add_parser("verify-chain", help="verify audit chain")
    p_verify.add_argument("register")

    p_mod = sub.add_parser("modulus", help="modulus check only")
    p_mod.add_argument("--sort-code", required=True)
    p_mod.add_argument("--account", required=True)
    p_mod.add_argument("--weights")

    p_check = sub.add_parser("check", help="evaluate one payment JSON")
    p_check.add_argument("register")
    p_check.add_argument("--input", required=True, help="payment JSON file")
    p_check.add_argument("--eml", help="original .eml from your mailbox")
    p_check.add_argument("--pdf", help="invoice PDF to inspect")
    p_check.add_argument("--history", help="paid history JSONL")
    p_check.add_argument("--weights")
    p_check.add_argument("--record", action="store_true",
                         help="append history row when verdict is PAY")
    p_check.add_argument("--json", action="store_true")
    p_check.add_argument("--report", help="write an HTML report here")

    p_demo = sub.add_parser(
        "demo", help="one-command fictional demo: PAY, HOLD, duplicate "
                     "and lookalike scenarios with an HTML report")
    p_demo.add_argument("--dir", default="supplier-payment-gate-demo",
                        help="new directory for demo files")

    p_imp = sub.add_parser(
        "import-suppliers",
        help="import suppliers from CSV atomically (all rows or none)")
    p_imp.add_argument("register")
    p_imp.add_argument("--csv", required=True)
    p_imp.add_argument("--verified-by",
                       help="default verifier when the CSV has no column")
    p_imp.add_argument("--approved-by",
                       help="second approver for overwrites")
    p_imp.add_argument("--weights")
    p_imp.add_argument("--allow-unchecked", action="store_true")
    p_imp.add_argument("--reason")

    p_batch = sub.add_parser(
        "check-csv",
        help="check a payments CSV export (Xero/QuickBooks/generic) "
             "before a payment run")
    p_batch.add_argument("register")
    p_batch.add_argument("--csv", required=True)
    p_batch.add_argument("--history", help="paid history JSONL")
    p_batch.add_argument("--weights")
    p_batch.add_argument("--record", action="store_true",
                         help="record PAY rows in history; duplicates "
                              "inside the batch block")
    p_batch.add_argument("--report", help="write an HTML report here")
    p_batch.add_argument("--json", action="store_true")

    p_msg = sub.add_parser(
        "check-message",
        help="paste an email or WhatsApp invoice-change message and "
             "check it before paying; never returns PAY")
    p_msg.add_argument("--register", help="pre-held supplier register")
    p_msg.add_argument("--supplier", help="supplier name as registered")
    p_msg.add_argument("--file", help="message text file (default: stdin)")
    p_msg.add_argument("--headers",
                       help="raw email headers file, if you have them")
    p_msg.add_argument("--demo", action="store_true",
                       help="run three fictional message scenarios")
    p_msg.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    weights = load_weights(args.weights) if getattr(args, "weights", None) else None

    if args.command == "init-register":
        if Path(args.register).exists():
            print("register already exists; refusing to overwrite")
            return 2
        save_register(args.register, new_register(args.salt))
        print(f"register created: {args.register}")
        return 0
    if args.command == "init-history":
        try:
            init_history(args.history)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 2
        print(f"history created: {args.history}")
        return 0
    if args.command == "register-add":
        try:
            register = load_register(args.register)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 2
        try:
            supplier, notes = register_add(
                register, args.name, args.sort_code, args.account,
                domains=args.domain, phone=args.phone,
                account_name=args.account_name, weight_rows=weights,
                allow_unchecked=args.allow_unchecked, reason=args.reason,
                verified_by=args.verified_by,
                approved_by=args.approved_by)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 2
        save_register(args.register, register)
        print(f"registered {supplier['name']} {supplier['sort_masked']} "
              f"{supplier['account_masked']} "
              f"modulus={supplier['modulus_at_registration']}")
        for note in notes:
            print(f"  note: {note}")
        return 0
    if args.command == "account-hash":
        try:
            register = load_register(args.register)
            sort6, acct8, notes = normalize_bank(args.sort_code,
                                                 args.account)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 2
        print(f"{mask_sort(sort6)} {mask_account(acct8)}")
        print(f"account_hash: "
              f"{account_hash(register['salt'], sort6, acct8)}")
        for note in notes:
            print(f"  note: {note}")
        return 0
    if args.command == "register-list":
        try:
            register = load_register(args.register)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 2
        for s in register["suppliers"]:
            print(f"{s['name']}  {s['sort_masked']} {s['account_masked']}  "
                  f"domains={','.join(s['domains']) or '-'}  "
                  f"phone={s['phone_masked'] or '-'}")
        return 0
    if args.command == "verify-chain":
        try:
            register = load_register(args.register)
        except ValueError as exc:
            print(str(exc))
            return 1
        ok, detail = verify_chain(register)
        print(detail)
        return 0 if ok else 1
    if args.command == "modulus":
        try:
            sort6, acct8, notes = normalize_bank(args.sort_code, args.account)
        except ValueError as exc:
            print(f"invalid: {exc}")
            return 2
        mod = modulus_check(sort6, acct8, weights)
        print(f"{mod['status']} {mask_sort(sort6)} {mask_account(acct8)}: "
              f"{mod['detail']}")
        return {"pass": 0, "fail": 5, "unknown": 4}[mod["status"]]
    if args.command == "demo":
        try:
            results, paths = run_demo(args.dir)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 2
        labels = ["registered details", "bank-detail change",
                  "same invoice again", "lookalike sender domain"]
        for label, result in zip(labels, results):
            print(f"[{label}]")
            _print_result(result)
        print(f"demo files: register={paths['register']} "
              f"history={paths['history']} csv={paths['payments_csv']} "
              f"report={paths['report']}")
        print("next: open the report, then check the demo CSV with "
              f"check-csv {paths['register']} --csv {paths['payments_csv']} "
              f"--history {paths['history']} --record")
        return 0
    if args.command == "check-message":
        import message_check
        if args.demo:
            for title, result in message_check.run_demo():
                print(f"[{title}]")
                message_check.print_result(result)
            return 0
        register = None
        if args.register:
            try:
                register = load_register(args.register)
            except ValueError as exc:
                print(f"REFUSED: {exc}")
                return 2
        if args.file:
            try:
                text = Path(args.file).read_text(encoding="utf-8")
            except OSError as exc:
                print(f"REFUSED: message file unreadable: {exc}")
                return 2
        else:
            import sys
            text = sys.stdin.read()
        headers_text = None
        if args.headers:
            try:
                headers_text = Path(args.headers).read_text(encoding="utf-8")
            except OSError as exc:
                print(f"REFUSED: headers file unreadable: {exc}")
                return 2
        result = message_check.check_message(
            text, register, args.supplier, headers_text)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            message_check.print_result(result)
        return {"NO-CHANGE-DETECTED": 0, "HOLD": 4,
                "DO-NOT-PAY": 5}[result["verdict"]]
    if args.command == "import-suppliers":
        try:
            register = load_register(args.register)
            count, errors = import_suppliers_csv(
                register, args.csv, verified_by=args.verified_by,
                approved_by=args.approved_by, weight_rows=weights,
                allow_unchecked=args.allow_unchecked, reason=args.reason)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 2
        if errors:
            print("REFUSED: nothing imported; fix these rows first")
            for error in errors:
                print(f"  {error}")
            return 2
        save_register(args.register, register)
        print(f"imported {count} supplier(s); register updated")
        return 0
    if args.command == "check-csv":
        if args.record and not args.history:
            print("REFUSED: --record requires --history <file>")
            return 2
        if args.record:
            problem = _record_preflight(args.history)
            if problem:
                print(f"REFUSED: {problem}")
                return 2
        try:
            register = load_register(args.register)
        except ValueError as exc:
            print(f"DO-NOT-PAY  {exc}")
            return EXIT["DO-NOT-PAY"]
        ok, detail = verify_chain(register)
        if not ok:
            print(f"DO-NOT-PAY  register integrity failure: {detail}")
            return EXIT["DO-NOT-PAY"]
        try:
            payments = payments_from_csv(args.csv)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 2
        if not payments:
            print("REFUSED: csv contains no payment rows")
            return 2
        history, history_hold = None, None
        if args.history:
            try:
                history = load_history(args.history)
            except HistoryMissing as exc:
                history_hold = (f"{exc}; duplicate and amount anomaly "
                                "checks cannot run against a file that "
                                "is not there")
            except ValueError as exc:
                print(f"DO-NOT-PAY  history integrity failure: {exc}")
                return EXIT["DO-NOT-PAY"]
        results = evaluate_batch(payments, register, history, weights,
                                 record=args.record,
                                 history_hold=history_hold)
        if args.record:
            rows = [r["history_row"] for r in results
                    if r["verdict"] == "PAY" and "history_row" in r]
            try:
                with open(args.history, "a", encoding="utf-8") as fh:
                    for row in rows:
                        fh.write(json.dumps(row) + "\n")
            except OSError as exc:
                print(f"REFUSED: could not record payments: {exc}")
                return 2
        if args.report:
            Path(args.report).write_text(render_html_report(results),
                                         encoding="utf-8")
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            for result in results:
                _print_result(result)
            counts = {v: sum(1 for r in results if r["verdict"] == v)
                      for v in ("PAY", "HOLD", "DO-NOT-PAY")}
            print(f"batch: PAY {counts['PAY']} HOLD {counts['HOLD']} "
                  f"DO-NOT-PAY {counts['DO-NOT-PAY']}"
                  + (f" report={args.report}" if args.report else ""))
        if any(r["verdict"] == "DO-NOT-PAY" for r in results):
            return EXIT["DO-NOT-PAY"]
        if any(r["verdict"] == "HOLD" for r in results):
            return EXIT["HOLD"]
        return 0
    if args.command == "check":
        if args.record and not args.history:
            print("REFUSED: --record requires --history <file> to "
                  "record the payment in")
            return 2
        if args.record:
            # Refuse before any verdict: a PAY that cannot be recorded
            # must never be printed first and fail afterwards. The
            # history must already exist (init-history); --record
            # never creates it implicitly, and a missing parent
            # directory is a refusal, not a traceback after PAY.
            problem = _record_preflight(args.history)
            if problem:
                print(f"REFUSED: {problem}")
                return 2
        try:
            register = load_register(args.register)
        except ValueError as exc:
            print(f"DO-NOT-PAY  {exc}")
            return EXIT["DO-NOT-PAY"]
        ok, detail = verify_chain(register)
        if not ok:
            print(f"DO-NOT-PAY  register integrity failure: {detail}")
            return EXIT["DO-NOT-PAY"]
        payment = json.loads(Path(args.input).read_text(encoding="utf-8"))
        history, history_hold = None, None
        if args.history:
            try:
                history = load_history(args.history)
            except HistoryMissing as exc:
                # Nonexistent is not empty: HOLD, never PAY, and say
                # how to initialise a genuinely new history.
                history_hold = (
                    f"{exc}; duplicate and amount anomaly checks "
                    "cannot run against a file that is not there")
            except ValueError as exc:
                print(f"DO-NOT-PAY  history integrity failure: {exc}")
                return EXIT["DO-NOT-PAY"]
        result = evaluate(payment, register, history, weights,
                          eml=parse_eml(args.eml) if args.eml else None,
                          pdf_path=args.pdf, history_hold=history_hold)
        recorded = False
        if args.record and result["verdict"] == "PAY" \
                and "history_row" in result:
            # Record before printing PAY, so a failed append can
            # never leave a printed PAY with no history row.
            try:
                with open(args.history, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(result["history_row"]) + "\n")
            except OSError as exc:
                print(f"REFUSED: could not record payment in history: {exc}")
                return 2
            recorded = True
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_result(result)
        if args.report:
            Path(args.report).write_text(render_html_report([result]),
                                         encoding="utf-8")
            print(f"report={args.report}")
        if recorded:
            print("recorded in history")
        return result["exit_code"]
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
