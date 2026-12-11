# Architectural Deep Dive: Alternate Header-Based Dispatch

## 1. System Overview & The LuCI/uHTTPd Web Stack

The Jio JIDU6J11 (6J11) router runs an OpenWrt-derived Linux distribution using `uhttpd` as its lightweight HTTP server. Dynamic endpoints are wired into LuCI (the standard OpenWrt Lua web framework). The JIDU6101 (6J01) uses the same web stack and endpoint layout.

In standard OpenWrt deployments, administrative requests are routed through standard LuCI controller dispatchers (`luci.dispatcher.dispatch`). However, in this firmware, the vendor introduced a custom controller module located at `/usr/lib/lua/luci/wcontroller/index.lua` mounted at:
```
POST /WCGI
POST /cgi-bin/luci/wcontroller/index
```

The vendor intended for `/WCGI` to act as a unified gateway for Web and external client interactions (e.g., mobile provisioning tools or optical network terminal ONT diagnostic tools).

---

## 2. The Secondary Header Route: `HTTP_REQUESTMETHOD`

Within `luci/wcontroller/index.lua`, the entry point `handleRequest()` inspects environment variables exported by `uhttpd`:

```lua
function handleRequest()
    local method = http.getenv("REQUEST_METHOD")
    local path = http.getenv("REQUEST_URI")

    -- To support ONT based few methods
    -- Login, ForcedLogin, Change_Password
    local headerRequestMethod = http.getenv("HTTP_REQUESTMETHOD") or ""
```

While standard REST architectures rely on the HTTP verb (`GET`, `POST`, `PUT`, `DELETE`) or path-based URL routing, the controller inspects a non-standard HTTP request header named `RequestMethod` (which `uhttpd` passes to Lua as `HTTP_REQUESTMETHOD` in CGI style).

### The Routing Decision Logic

At lines 860–880 of `wcontroller/index.lua`:
```lua
elseif
    method == "POST"
    and path == "/WCGI"
    and headerRequestMethod ~= ""
    and (
        headerRequestMethod == "Login"
        or headerRequestMethod == "ForcedLogin"
        or headerRequestMethod == "Change_Password"
    )
then
    jioUtil.logger("Header RequestMethod entered: " .. headerRequestMethod)

    local headermethods = require("luci.wrequests.headermethods")
    local rawData = luci.http.content()
    local request = json.decode(rawData)
    local result = headermethods[headerRequestMethod](jioUtil.sanitizeHtml(jioUtil.trim(request)))

    luci.http.prepare_content("application/json")
    luci.http.status(200, "OK")
    luci.http.write(json.encode(result, true))
    return
```

### Architectural Implications

1. **Dual-Stack Attack Surface:** The router maintains two entirely different routing engines simultaneously:
   - The primary JSON-RPC engine (`method: "login"`, `method: "changeUserPassword"`, etc.) expecting a standard JSON-RPC 2.0 wrapper object.
   - The hidden header-method engine (`RequestMethod: Login`, `RequestMethod: ForcedLogin`, `RequestMethod: Change_Password`) expecting flat JSON payloads.
2. **Schema Inconsistency (PascalCase vs camelCase):**
   - JSON-RPC schema: `{"username": "admin", "password": "..."}`
   - Header route schema: `{"Admin_Name": "admin", "Admin_Password": "..."}`
3. **Audit Blindspot:** Standard web application security scanners (DAST) testing the endpoint `/WCGI` with standard JSON-RPC calls never trigger this code branch because it requires the explicit header `RequestMethod: <MethodName>`.

---

## 3. Sequence of Request Processing

```mermaid
sequenceDiagram
    autonumber
    actor Client as Client / Auditor
    participant uhttpd as uHTTPd (Web Server)
    participant Index as luci/wcontroller/index.lua
    participant HeaderMethods as luci/wrequests/headermethods.lua
    participant Sauth as luci.sauth (Session Storage)

    Client->>uhttpd: POST /WCGI (Header: "RequestMethod: ForcedLogin")
    uhttpd->>Index: handleRequest()
    Index->>Index: Read getenv("HTTP_REQUESTMETHOD")
    Note over Index: Matches "ForcedLogin"
    Index->>HeaderMethods: ForcedLogin(body)
    HeaderMethods->>HeaderMethods: Validate Admin_Name & Admin_Password
    HeaderMethods->>Sauth: Search duplicateAdminSession in /tmp/luci-sessions
    HeaderMethods->>Sauth: sauth.kill(existingSessionId)
    HeaderMethods->>Sauth: sauth.write(newSid, sessionData)
    HeaderMethods-->>Index: Return { Response_Code: 200, uid: token-sid }
    Index-->>Client: HTTP 200 OK + JSON { "uid": "..." }
```

In the next document, [02-session-management-and-tokens.md](02-session-management-and-tokens.md), we explore how the session tokens are formed and why `ForcedLogin` allows evicting existing administrators.

---

## 4. Model note — JIDU6101 (6J01)

The MediaTek 6J01 runs the same LuCI/uHTTPd shape and exposes the same `/WCGI` header dispatch: `RequestMethod: Login` authenticates and returns a composite `uid`, and the token/session bridge is intact. The difference is downstream — `luci.model.jio.session.setPassword` on the 6J01 uses `luci.sys.user.setpasswd` instead of the vulnerable `os.execute` construction, and the password-history helper is shell-quoted. The routing flaw (CWE-288) and the eviction flaw (CWE-287) are therefore still present on the 6J01; only the root sink (CWE-78) is fixed. See [06-model-compatibility.md](06-model-compatibility.md).
