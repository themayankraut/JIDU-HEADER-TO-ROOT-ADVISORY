#!/usr/bin/env python3
"""
session_resilience_demo.py - Integrated Resilient Session Manager Demo

Copyright (c) 2026. Licensed under PolyForm Strict License 1.0.0.
All rights reserved. Redistribution, derivative works, and commercial use are prohibited.
See LICENSE.md for complete terms.

DISCLAIMER:
Testing must ONLY be conducted on personally owned hardware purchased outright
through Jio's authorized retail channels. DO NOT test against Jio AirFiber
leased/subscription infrastructure.
"""

import sys
import json
import ssl
import argparse
import urllib.request
import urllib.error


class ResilientJioSession:
    """
    Manages robust authentication to Jio IDU OpenWrt routers.
    Implements standard JSON-RPC authentication with automatic session eviction
    via RequestMethod: ForcedLogin when HTTP 409 Conflict is encountered.
    """

    def __init__(self, host: str = "192.168.31.1", mock: bool = False):
        self.host = host.rstrip("/")
        self.mock = mock
        self.endpoint = f"https://{self.host}/WCGI"
        self.token = None
        self.sid = None
        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.check_hostname = False
        self.ssl_ctx.verify_mode = ssl.CERT_NONE

    def _send_request(self, headers: dict, data: dict) -> tuple[int, dict, dict]:
        """Sends an HTTP POST request and returns (status_code, response_json, response_headers)."""
        if self.mock:
            return self._mock_send_request(headers, data)

        body_bytes = json.dumps(data).encode("utf-8")
        req_headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body_bytes)),
        }
        req_headers.update(headers)

        req = urllib.request.Request(self.endpoint, data=body_bytes, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=10) as resp:
                status = resp.getcode()
                raw = resp.read().decode("utf-8")
                resp_headers = dict(resp.headers)
                try:
                    parsed = json.loads(raw)
                except Exception:
                    parsed = {"raw": raw}
                return status, parsed, resp_headers
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = {"raw": raw}
            return e.code, parsed, dict(e.headers)
        except Exception as e:
            return 0, {"error": str(e)}, {}

    def _mock_send_request(self, headers: dict, data: dict) -> tuple[int, dict, dict]:
        """Simulates router responses for offline verification."""
        header_method = headers.get("RequestMethod", "")

        # 1. ForcedLogin header route
        if header_method == "ForcedLogin":
            print("[Mock Router] Received RequestMethod: ForcedLogin. Evicting previous session...")
            return 200, {
                "Response_Code": "200",
                "Result": "OK",
                "uid": "mocktoken12345678-mocksid87654321",
                "DeviceState": "0"
            }, {}

        # 2. Standard JSON-RPC login when an active session already exists
        if data.get("method") == "login":
            if getattr(self, "_mock_conflict_simulated", False) is False:
                self._mock_conflict_simulated = True
                print("[Mock Router] Active session detected in /tmp/luci-sessions!")
                return 409, {
                    "status": "ERROR",
                    "code": "ERR_ACTIVE_SESSION",
                    "message": "An Active Session already exists for the User"
                }, {}
            else:
                return 200, {
                    "status": "OK",
                    "results": {"token": "cleantoken11112222", "loggedId": "cfg012e84"}
                }, {"Set-Cookie": "sysauth=cleansid33334444; Path=/"}

        # 3. Authenticated RPC call
        if data.get("method") == "getSystemInformation":
            if headers.get("Authorization") and "sysauth" in headers.get("Cookie", ""):
                return 200, {
                    "status": "OK",
                    "result": {
                        "model": "JIDU6411",
                        "firmware": "6j11 3.2.6",
                        "uptime": "14 days, 3 hours",
                        "mac": "AA:BB:CC:DD:EE:FF"
                    }
                }, {}
            return 401, {"status": "ERROR", "message": "Unauthorized"}, {}

        return 400, {"status": "ERROR", "message": "Bad Request"}, {}

    def login(self, username: str = "admin", password: str = "Test@121") -> bool:
        """
        Executes resilient authentication:
        1. Tries standard JSON-RPC login.
        2. If 409 Conflict (stuck session), triggers RequestMethod: ForcedLogin.
        3. Bridges tokens into RPC format.
        """
        print(f"\n[*] Initiating authentication for user '{username}' on {self.host}...")

        # Step 1: Standard JSON-RPC Login
        rpc_login_payload = {
            "jsonrpc": "2.0",
            "method": "login",
            "params": {"username": username, "password": password},
            "id": 1,
        }
        status, resp, headers = self._send_request({}, rpc_login_payload)
        print(f"[*] Standard JSON-RPC Login response: HTTP {status}")

        if status == 200 and resp.get("status") == "OK":
            self.token = resp.get("results", {}).get("token")
            # Extract sysauth cookie
            cookie_header = headers.get("Set-Cookie", "")
            if "sysauth=" in cookie_header:
                self.sid = cookie_header.split("sysauth=")[1].split(";")[0].strip()
            print(f"[+] Standard login successful! Token: {self.token[:8]}... SID: {self.sid}")
            return True

        # Check for Session Conflict (HTTP 409 or duplicate session message)
        is_conflict = (status == 409) or ("Active Session" in resp.get("message", ""))
        if is_conflict:
            print("[!] Encountered Session Lockout (HTTP 409 / Active session detected).")
            print("[*] Engaging Approach 1: Unsticking session via RequestMethod: ForcedLogin...")

            header_auth = {"RequestMethod": "ForcedLogin"}
            forced_body = {
                "Admin_Name": username,
                "Admin_Password": password,
            }

            f_status, f_resp, _ = self._send_request(header_auth, forced_body)
            print(f"[*] ForcedLogin response: HTTP {f_status} -> {f_resp.get('Result', 'FAIL')}")

            uid = f_resp.get("uid", "")
            if f_status == 200 and "-" in uid:
                self.token, self.sid = uid.split("-", 1)
                print(f"[+] Session successfully recovered and bridged!")
                print(f"    - Bearer Token: {self.token}")
                print(f"    - Session ID  : {self.sid}")
                return True
            else:
                print(f"[-] ForcedLogin recovery failed: {f_resp}")
                return False

        print(f"[-] Authentication failed: {resp.get('message', resp)}")
        return False

    def query_system_info(self) -> dict:
        """Issues a safe, non-destructive diagnostic JSON-RPC call using the bridged credentials."""
        if not self.token or not self.sid:
            print("[-] Cannot query system info: Not authenticated.")
            return {}

        headers = {
            "Authorization": f"Bearer {self.token}",
            "Cookie": f"sysauth={self.sid}",
        }
        payload = {
            "jsonrpc": "2.0",
            "method": "getSystemInformation",
            "params": {},
            "id": 2,
        }

        print("\n[*] Sending diagnostic getSystemInformation probe...")
        status, resp, _ = self._send_request(headers, payload)
        if status == 200:
            print("[+] Verified administrative access successfully!")
            print(f"[+] Device Info: {json.dumps(resp.get('result', resp), indent=2)}")
            return resp
        else:
            print(f"[-] Query failed (HTTP {status}): {resp}")
            return {}


def main():
    parser = argparse.ArgumentParser(description="Jio IDU Resilient Session Manager & Verification Tool")
    parser.add_argument("--host", default="192.168.31.1", help="Target router IP (default: 192.168.31.1)")
    parser.add_argument("--user", default="admin", help="WebUI username (default: admin)")
    parser.add_argument("--password", default="Test@121", help="WebUI password (default: Test@121)")
    parser.add_argument("--mock", action="store_true", help="Run in offline mock simulation mode")

    args = parser.parse_args()

    print("=" * 70)
    print("Jio IDU Flasher Integration Demo: Resilient Session Architecture")
    print("=" * 70)

    session = ResilientJioSession(host=args.host, mock=args.mock)
    if session.login(username=args.user, password=args.password):
        session.query_system_info()
        print("\n[SUCCESS] Integration approach verified: Ready for production flasher embedding.")
    else:
        print("\n[FAILURE] Unable to establish authenticated session.")


if __name__ == "__main__":
    main()
