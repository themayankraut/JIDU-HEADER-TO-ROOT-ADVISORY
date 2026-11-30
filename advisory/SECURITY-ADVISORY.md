# SECURITY ADVISORY

**Advisory ID:** SECADV-2026-JIDU-001  
**Title:** Chained Remote Root Command Execution via Alternate Header Routing & Insecure Password History Hashing  
**Vendor:** Jio Platforms Limited / Reliance Jio  
**Target:** Jio JIDU6411 (IDU) Router  
**Affected Firmware:** Firmware version `6j11 3.2.6` (and earlier builds sharing the LuCI `wcontroller` package)  
**Classification:** CWE-78 (OS Command Injection), CWE-288 (Alternate Path Authentication), CWE-287 (Improper Authentication)  
**CVSS v3.1 Base Score:** 8.4 (High)  
**CVSS v3.1 Vector:** `CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H`  
*(Note: If default or weak administrative credentials are used on LAN, score elevates to 9.6 Critical: `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`)*

---

## 1. Executive Summary

A critical security vulnerability exists in the Jio JIDU6411 router firmware that allows an authenticated administrative user on the local network (LAN) to execute arbitrary operating system commands with superuser (`root`) privileges and enable permanent remote SSH management access.

The vulnerability is composed of three interconnected flaws:
1. **Alternate Header-Based Dispatch (CWE-288):** An undocumented routing mechanism inside `/usr/lib/lua/luci/wcontroller/index.lua` that responds to the `RequestMethod` HTTP header.
2. **Arbitrary Session Eviction (CWE-287):** The `ForcedLogin` header method unconditionally terminates existing legitimate administrative sessions and issues fresh credentials.
3. **OS Command Injection (CWE-78):** Insecure shell formatting inside `/usr/lib/lua/luci/model/jio/util.lua` during password history HMAC calculation, reachable via the `changeUserPassword` administrative JSON-RPC API.

---

## Important Notice & Testing Disclaimer

> [!WARNING]
> **Permitted Hardware Only:** Testing and verification of this advisory must **ONLY** be performed on personally owned hardware purchased legally through Jio's official retail channels.
> 
> **Do NOT** execute tests, payloads, or scans against hardware or customer-premises equipment (CPE/IDU/ODU) provided or leased by Jio for active **Jio AirFiber** connections. Testing on service-provider infrastructure violates ISP terms of service, telecommunications agreements, and legal statutes.

---

## 2. Technical Vulnerability Descriptions

### Component 1: Hidden Header Routing (`luci/wcontroller/index.lua`)
- **Vulnerability:** Bypasses conventional URL and JSON-RPC dispatch logic by checking for an environmental header `HTTP_REQUESTMETHOD`.
- **Impact:** Dispatches requests directly to `/usr/lib/lua/luci/wrequests/headermethods.lua`.

### Component 2: Forced Session Eviction (`luci/wrequests/headermethods.lua`)
- **Vulnerability:** Invoking `RequestMethod: ForcedLogin` with valid credentials calls `sauth.kill(existingAdminSession.id)`, kicking active administrators off the device and generating a composite token `uid = <token>-<sid>`.
- **Impact:** Allows session hijacking and allows bridging the header-authenticated session into the standard LuCI JSON-RPC endpoint.

### Component 3: Command Injection in Password History Hashing (`luci/model/jio/util.lua`)
- **Vulnerability:** When `changeUserPassword` is called, the server records the password hash using:
  ```lua
  local command = string.format('echo -n %s | openssl dgst -sha256 -mac HMAC -macopt key:%s | cut -d " " -f 2', safePassword, safeKey)
  local hashPassword = remove_newline(luci.sys.exec(command))
  ```
- **Filter Flaw:** The validation rule in `/usr/lib/lua/luci/model/jio/rules/common/vlib.lua` uses a negative character blacklist that prohibits quotes, backticks, pipes, and whitespace, but permits `$()`, `{}`, and `${IFS}`.
- **Impact:** Shell commands embedded within the password string (such as `Aa1$(passwd${IFS}-d${IFS}root)`) are evaluated by `/bin/sh` with `root` privileges.

---

## 3. Exploit Chain Summary

1. **Authentication:** The attacker sends a `POST /WCGI` request containing the `RequestMethod: ForcedLogin` header with administrative credentials.
2. **Session Extraction:** The router returns `{"uid": "<token>-<sid>"}`. The attacker extracts `token` and `sid`.
3. **RPC Transition:** The attacker constructs JSON-RPC requests to `/WCGI` with `Cookie: sysauth=<sid>` and `Authorization: Bearer <token>`.
4. **Command Execution:** The attacker calls `changeUserPassword` with three micro-payloads:
   - `Aa1$(passwd${IFS}-d${IFS}root)` $\rightarrow$ Clears root password in `/etc/shadow`.
   - `Cc2$(killall${IFS}dropbear)` $\rightarrow$ Stops hung Dropbear instances.
   - `Dd3$(dropbear${IFS}-B)` $\rightarrow$ Spawns Dropbear SSH daemon in background mode.
5. **Root Access:** Attacker connects to `192.168.31.1:22` over SSH as `root` without a password.

---

## 4. Remediation & Patches

The following patches must be applied:
1. **Replace Subshell Crypto:** Modify `luci/model/jio/util.lua` to calculate HMACs via `nixio.crypto.hmac("sha256", key)` directly in Lua memory.
2. **Deprecate Alternate Header Dispatch:** Remove `HTTP_REQUESTMETHOD` handling from `luci/wcontroller/index.lua`.
3. **Enforce Whitelist Validation:** Update `hasValidChars1` in `vlib.lua` to enforce a strict whitelist: `^[A-Za-z0-9@#%^&*!+=._-]+$`.

Refer to the `patches/` directory for unified diff files.
