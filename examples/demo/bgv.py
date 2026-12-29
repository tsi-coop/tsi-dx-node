#!/usr/bin/env python3
"""Background verification between an employer and its verifiers, on two machines. Guide: feeds/background-verification/README.md"""
import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
os.environ.update(DX_DEMO_KIND="bgv", DX_DEMO_SCRIPT="./bgv.py")
# This demo's own folders, containers and ports, so that it can be set up and removed without touching the others.
for name, value in (("DX_PARTNER_HOME", str(HERE / ".state-bgv")), ("DX_REGISTRY_HOME", str(HERE / ".state-bgv-registry")),
                    ("DX_PARTNER_PROJECT", "dxbgv"), ("DX_PARTNER_PORT", "28282"), ("DX_JOIN_PORT", "28290")):
    os.environ.setdefault(name, value)

import partner   # noqa: E402  reads the settings above

sys.exit(partner.main())
