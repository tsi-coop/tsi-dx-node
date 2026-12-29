#!/usr/bin/env python3
"""Loan approvals between a bank and its fintechs, on two machines. Guide: feeds/loan-approval/README.md"""
import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
os.environ.update(DX_DEMO_KIND="loan", DX_DEMO_SCRIPT="./loan.py")
# This demo's own folders, containers and ports, so that it can be set up and removed without touching the others.
for name, value in (("DX_PARTNER_HOME", str(HERE / ".state-partner")), ("DX_REGISTRY_HOME", str(HERE / ".state-registry")),
                    ("DX_PARTNER_PROJECT", "dxpartner"), ("DX_PARTNER_PORT", "28182"), ("DX_JOIN_PORT", "28190")):
    os.environ.setdefault(name, value)

import partner   # noqa: E402  reads the settings above

sys.exit(partner.main())
