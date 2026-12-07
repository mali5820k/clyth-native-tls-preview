#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Refuse a stale Linux binding if the release compiler changes its scalar ABI."""
import pathlib
import re
import sys

ir = pathlib.Path(sys.argv[1]).read_text()
for name, param in (("rsaPrivateOctet", ""), ("rsaKeyExtent", ""), ("rsaNowDecimal", "i32"), ("rsaArmDeadline", "i32")):
    symbol = f"@k.result.rsaos.{name}"
    declaration = "declare {i32,i1} " + symbol + "(" + param + ")"
    if declaration not in ir.splitlines() or not re.search(r"call \{i32,i1\} " + re.escape(symbol) + r"\(", ir):
        raise SystemExit(f"unsupported checked ABI for {name}")
    if re.search(r'call .*?@f\.rsaos\.' + name + r'\(', ir):
        raise SystemExit(f"unsupported plain ABI use for {name}")
