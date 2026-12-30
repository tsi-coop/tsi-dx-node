#!/usr/bin/env python3
"""Cyber assurance between a vendor and its client banks, on two or more machines. Guide: feeds/cyber-assurance/README.md"""
import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
os.environ.update(DX_DEMO_KIND="cyber", DX_DEMO_SCRIPT="./cyber.py")
# This demo's own folders, containers and ports, so that it can be set up and removed without touching the others.
for name, value in (("DX_PARTNER_HOME", str(HERE / ".state-cyber")), ("DX_REGISTRY_HOME", str(HERE / ".state-cyber-registry")),
                    ("DX_PARTNER_PROJECT", "dxcyber"), ("DX_PARTNER_PORT", "28382"), ("DX_JOIN_PORT", "28390")):
    os.environ.setdefault(name, value)

import partner   # noqa: E402  reads the settings above

sys.exit(partner.main())
