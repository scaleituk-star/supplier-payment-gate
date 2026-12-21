#!/usr/bin/env python3
"""Validate package structure: frontmatter, required files, no placeholders."""
import re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
REQUIRED = ["SKILL.md","README.md","LICENSE","CHANGELOG.md","CONTRIBUTING.md",
 "SECURITY.md","scripts/payment_gate.py","scripts/secret_scan.py",
 "scripts/validate_skill.py","scripts/benchmark.py","scripts/calibration.py",
 "scripts/install.py","tests/test_payment_gate.py","docs/DESIGN.md",
 "docs/SAFETY.md","docs/CALIBRATION.md","docs/DECISIONS.md",
 "examples/payment-pay.json","examples/payment-bank-change.json",
 "examples/invoice-email.eml",".github/workflows/ci.yml","pyproject.toml",
 "docs/ACCOUNTING.md","examples/suppliers.csv","examples/payments.csv",
 "scripts/supplier_payment_gate.py"]
PLACEHOLDERS = ("TODO","FIXME","Lorem ipsum","your-name-here","TBD")
def validate(root=ROOT):
    problems=[f"missing required file: {r}" for r in REQUIRED if not (root/r).is_file()]
    skill=root/"SKILL.md"
    if skill.is_file():
        text=skill.read_text(encoding="utf-8")
        if not text.startswith("---"): problems.append("SKILL.md has no YAML frontmatter")
        else:
            front=text.split("---",2)[1]
            for f in ("name:","description:"):
                if f not in front: problems.append(f"SKILL.md frontmatter missing {f}")
            d=re.search(r"description:\s*(.+)",front)
            if d and not re.search(r"\b(use when|use this|trigger)",d.group(1),re.I):
                problems.append("SKILL.md description is not trigger-phrased")
    lic=root/"LICENSE"
    if lic.is_file():
        text=lic.read_text(encoding="utf-8")
        for n in ("MIT License","Raj Shekhar Parmar","Scale IT UK Ltd","THE SOFTWARE IS PROVIDED"):
            if n not in text: problems.append(f"LICENSE missing: {n}")
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix in (".md",".py",".yml") and ".git" not in path.parts and path.name!="validate_skill.py":
            text=path.read_text(encoding="utf-8",errors="replace")
            for m in PLACEHOLDERS:
                if m in text: problems.append(f"placeholder {m} in {path.relative_to(root)}")
    return problems
def main():
    problems=validate()
    if problems:
        print("VALIDATION FAILED"); [print(" ",p) for p in problems]; return 1
    print("validation pass"); return 0
if __name__=="__main__": raise SystemExit(main())
