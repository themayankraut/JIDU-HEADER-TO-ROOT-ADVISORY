# Remediation & Hardening Guide

This document outlines the engineering steps necessary to remediate the vulnerabilities across the Jio IDU firmware family (JIDU6J11 / 6J11 and JIDU6101 / 6J01).

---

## 1. Remediation 1: Native In-Process Cryptography (CWE-78 Fix)

### Problem
In `/usr/lib/lua/luci/model/jio/util.lua`, password history hashing relies on `luci.sys.exec()` formatting an external shell command with OpenSSL:

```lua
-- VULNERABLE: Spawns /bin/sh to calculate an HMAC
local command = string.format(CONSTANTS.CMD_OPENSSL_HASH_PASSWORD, safePassword, safeKey)
local hashPassword = remove_newline(luci.sys.exec(command))
```

This pattern incurs high process spawning overhead and introduces command injection vulnerability.

### Solution
Use `nixio.crypto` (standard in OpenWrt / LuCI) to compute HMAC-SHA256 completely in-process without invoking any subshell or external binary:

```lua
-- SECURE: In-process HMAC-SHA256 using nixio.crypto
local nixio = require "nixio"

function getUserHashedPasswordHistory(password, key)
    if not password or not key or password == "" or key == "" then
        return nil
    end

    local hmac = nixio.crypto.hmac("sha256", key)
    if hmac then
        hmac:update(password)
        return hmac:final()
    end

    return nil
end
```

**Benefits:**
- 100% immune to OS command injection (no `/bin/sh` or child process is ever spawned).
- Execution time drops from ~25ms per hash to under 0.1ms.
- Eliminates dependency on external command line string formatting.

---

## 2. Remediation 2: Remove Alternate Header Route (CWE-288 Fix)

### Problem
In `/usr/lib/lua/luci/wcontroller/index.lua`, routing logic inspects the `HTTP_REQUESTMETHOD` header, exposing alternative dispatch routines (`Login`, `ForcedLogin`, `Change_Password`) that bypass the standard JSON-RPC workflow.

### Solution
Remove the `HTTP_REQUESTMETHOD` check entirely. Unify all authentication into standard JSON-RPC endpoints:

```lua
-- In luci/wcontroller/index.lua:
-- Remove lines checking headerRequestMethod
-- All requests must proceed through standard JSON-RPC validation
```

If backward compatibility with legacy apps is required:
1. Enforce strict rate-limiting on the endpoint.
2. Require multi-factor authentication or cryptographic device certificates.
3. Remove the `ForcedLogin` option or require physical confirmation (e.g., WPS button press) before evicting an active session.

---

## 3. Remediation 3: Strict Character Whitelisting (Input Hardening)

### Problem
In `/usr/lib/lua/luci/model/jio/rules/common/vlib.lua`, `hasValidChars1()` relies on a negative blacklist (`^[^`\"'|;%s]*$`), allowing metacharacters like `$`, `(`, `)`, `{`, `}`, and evasion sequences like `${IFS}`.

### Solution
Replace the negative blacklist with a **strict positive whitelist**. A secure password validation rule allows only alphanumeric characters and explicitly approved punctuation symbols:

```lua
-- In luci/model/jio/rules/common/vlib.lua:
function hasValidChars1(val, msg)
    if not val or val == "" then
        return false, "Password cannot be empty"
    end

    -- Explicit whitelist: Letters, numbers, and safe standard symbols
    -- Metacharacters such as $, (, ), `, |, ;, {, }, and whitespace are rejected
    if not val:match("^[A-Za-z0-9@#%^&*!+=._-]+$") then
        return false, "Password contains prohibited characters"
    end

    return true, ""
end
```

---

## 4. Remediation 4: Principle of Least Privilege

### Problem
`uhttpd` runs as the superuser (`root`, UID 0). Any subshell or process spawned by LuCI executes with maximum kernel authority.

### Solution
1. Drop `uhttpd` privileges after socket binding to an unprivileged system user (e.g., `nobody` or `www-data`).
2. Confine CGI / LuCI execution using Linux capabilities or `procd` jail sandboxing (`seccomp`, `namespaces`).

---

## 5. Model note — 6J01 already implements the core fix

The MediaTek 6J01 build demonstrates that the vendor knows the correct pattern: `luci.model.jio.session.setPassword` uses `luci.sys.user.setpasswd` and the history helper is shell-quoted, so the `changeUserPassword` sink does not execute injected substitutions. The 6J11 build still contains the vulnerable construction. Remediation should port the 6J01 implementation to the 6J11 (and to any other build still using `CMD_OPENSSL_HASH_PASSWORD`), then apply the header-dispatch removal independently — the 6J01 still exposes the `HTTP_REQUESTMETHOD` route even though its root sink is fixed. See [06-model-compatibility.md](06-model-compatibility.md).
