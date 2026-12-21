#!/usr/bin/env python3
"""Importable alias: `python3 -m supplier_payment_gate` and library use.

The engine lives in payment_gate.py so the agent-skill package and the
pip package share one implementation, never two copies.
"""
from payment_gate import *  # noqa: F401,F403
from payment_gate import main

if __name__ == "__main__":
    raise SystemExit(main())
