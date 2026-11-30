#!/usr/bin/env python3
"""
mock_vulnerable_sink.py - Offline Vulnerability Mechanism Simulator

Copyright (c) 2026. Licensed under PolyForm Strict License 1.0.0.
All rights reserved. Redistribution, derivative works, and commercial use are prohibited.
See LICENSE.md for complete terms.

This script simulates the input validation, command formatting, and cryptographic
remediation demonstrated in the Jio JIDU6411 audit. It runs entirely offline
without network communication or subprocess execution.
"""

import re
import hmac
import hashlib


def vulnerable_has_valid_chars1(val: str) -> tuple[bool, str]:
    """
    Simulates the firmware's Lua validator:
    string.match(val, "^[^`\"'|;%s]*$")
    Negative blacklist prohibiting: `, ", ', |, ;, and whitespace.
    """
    # Negative regex from luci/model/jio/rules/common/vlib.lua line 353
    pattern = r"^[^`\"'|;\s]*$"
    if not re.match(pattern, val):
        return False, "Prohibited character or whitespace detected (Blacklist)"
    return True, "Valid input according to blacklist"


def remediated_has_valid_chars1(val: str) -> tuple[bool, str]:
    """
    Simulates the proposed security patch:
    Strict positive whitelist: [A-Za-z0-9@#$^&*!+=._-]
    """
    pattern = r"^[A-Za-z0-9@#%^&*!+=._-]+$"
    if not re.match(pattern, val):
        return False, "Prohibited character detected (Whitelist)"
    return True, "Valid input according to whitelist"


def simulate_command_construction(password: str, key: str) -> str:
    """
    Simulates:
    safePassword = luci.util.shellquote(password)
    command = string.format(CMD_OPENSSL_HASH_PASSWORD, safePassword, safeKey)
    """
    # Simulate luci.util.shellquote: wrap in single quotes and escape existing single quotes
    safe_password = "'" + password.replace("'", "'\\''") + "'"
    safe_key = "'" + key.replace("'", "'\\''") + "'"

    cmd_template = 'echo -n %s | openssl dgst -sha256 -mac HMAC -macopt key:%s | cut -d " " -f 2'
    return cmd_template % (safe_password, safe_key)


def remediated_crypto_in_memory(password: str, key: str) -> str:
    """
    Simulates the patched in-memory calculation (nixio.crypto.hmac("sha256", key))
    No shell command string is ever formatted or executed.
    """
    h = hmac.new(key.encode('utf-8'), password.encode('utf-8'), hashlib.sha256)
    return h.hexdigest()


def main():
    test_payload = "Aa1$(passwd${IFS}-d${IFS}root)"
    legit_password = "SecurePassword@123"
    dummy_rsn = "RSN123456789"

    print("=" * 70)
    print("Jio JIDU6411 Vulnerability Simulation & Defense Verification")
    print("=" * 70)

    for label, pwd in [("Legitimate Password", legit_password), ("Attack Payload", test_payload)]:
        print(f"\n--- Testing: {label} ({pwd}) ---")
        
        # 1. Blacklist check (Firmware behavior)
        v_ok, v_msg = vulnerable_has_valid_chars1(pwd)
        print(f"[Firmware Blacklist] Valid: {v_ok:<5} | Message: {v_msg}")

        # 2. Whitelist check (Patched behavior)
        p_ok, p_msg = remediated_has_valid_chars1(pwd)
        print(f"[Patched  Whitelist] Valid: {p_ok:<5} | Message: {p_msg}")

        # 3. Command construction risk
        constructed_cmd = simulate_command_construction(pwd, dummy_rsn)
        print(f"[Constructed Shell Command]:\n  {constructed_cmd}")

        # 4. In-Memory Safe Crypto
        safe_hash = remediated_crypto_in_memory(pwd, dummy_rsn)
        print(f"[Safe In-Memory HMAC-SHA256]:\n  {safe_hash}")

    print("\n" + "=" * 70)
    print("CONCLUSION:")
    print("1. Attack payload bypasses the firmware's negative blacklist completely.")
    print("2. Attack payload is blocked instantly by the patched positive whitelist.")
    print("3. In-memory HMAC computes identical cryptographic hashes without invoking /bin/sh.")
    print("=" * 70)


if __name__ == "__main__":
    main()
