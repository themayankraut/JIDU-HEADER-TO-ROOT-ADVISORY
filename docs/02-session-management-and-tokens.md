# Session Management, Eviction (`ForcedLogin`), & Token Reconstruction

## 1. Single Administrative Session Enforcement

In enterprise and carrier-grade routers, concurrent administrative sessions are often restricted to avoid race conditions and configuration corruption. The Jio IDU firmware enforces this rule in `luci/wrequests/headermethods.lua`:

```lua
local function getDuplicateAdminSession()
    local duplicateAdminSession = nil
    if nixio.fs.dir(CONSTANTS.CONFIG_LUCI["SESSION_PATH"]) ~= nil then
        for id in nixio.fs.dir(CONSTANTS.CONFIG_LUCI["SESSION_PATH"]) do
            local sdat = sauth.read(id, nil, true)
            if sdat and sdat.userType and sdat.userType == MAPPINGS["USER_TYPE"][1] and sdat.status == true then
                duplicateAdminSession = sdat
                duplicateAdminSession.id = id
            end
        end
    end
    return duplicateAdminSession
end
```

When an administrator is already logged into the WebUI, any secondary authentication attempt sent via `RequestMethod: Login` returns an HTTP 409 conflict error:
```json
{
  "Response_Code": "409",
  "Result": "Conflict",
  "Error_Message": "An Active Session already exists for the User"
}
```

---

## 2. The `ForcedLogin` Session Eviction Flaw

To allow technicians or automated systems to regain control of a locked router, the firmware exposes `RequestMethod: ForcedLogin`.

When invoked, `headermethods.Login(req, true)` is called with `forcedLogin = true`:

```lua
if forcedLogin == true then
    if factoryState == 1 then
        response.Error_Message = "Unauthorized"
        return response
    end
    -- Forced login to kill Active session
    if existingAdminSession ~= nil then
        -- kill the Active session
        sauth.kill(existingAdminSession.id)
    else
        response.Error_Message = "Unauthorized"
        return response
    end
end
```

### Security Implications

1. **Denial of Service Against Active Administrators:** Any client possessing administrative credentials (or guessing default/weak credentials) can instantly terminate the active session of a legitimate operator without warning.
2. **Deterministic Session Takeover:** The existing session file on disk (`/tmp/luci-sessions/<id>`) is unlinked, and a fresh session is provisioned immediately.

---

## 3. Session Generation and the `uid` Composite Identifier

Once the prior session is terminated, a new session is written to disk via `luci.sauth`:

```lua
local token = luci.sys.uniqueid(16)
local sid = luci.sys.uniqueid(16)
sauth.reap()

local sessionObject = {
    id = sid,
    user = loggedUser,
    userType = userType,
    token = token,
    secret = luci.sys.uniqueid(16),
    timeout = timeout,
    status = (factoryState ~= 1)
}
sauth.write(sid, sessionObject)

response.uid = token .. "-" .. tostring(sid)
```

The response returned to the client contains:
```json
{
  "DeviceState": "0",
  "Response_Code": "200",
  "Result": "OK",
  "uid": "1a2b3c4d5e6f7a8b-9c0d1e2f3a4b5c6d"
}
```

---

## 4. The Factory Gate & The JSON-RPC Bridge

### Why `headermethods.Change_Password` Fails in Production
The `headermethods.lua` module exposes a `Change_Password` function, but it is protected by a strict factory state check:

```lua
function headermethods.Change_Password(req)
    local factoryStateStatus, factoryStateMsg, factoryState = jioSystem.get_factory_reset_state()
    if factoryState ~= 1 then
        return { Response_Code = "400", Result = "Failed", Error_Message = "Unauthorized" }
    end
    ...
```

On any operational router, `factoryState` is `0` (not in factory default state). Therefore, calling `RequestMethod: Change_Password` always returns `400 Unauthorized`.

### Crossing the Bridge to JSON-RPC
However, the `uid` string issued by `ForcedLogin` is a concatenation of the two fundamental secrets that power LuCI's JSON-RPC authentication:
- **Part 1 (Token):** `uid.split('-')[0]` (16 random hex chars)
- **Part 2 (Session ID / SID):** `uid.split('-')[1]` (16 random hex chars)

In `luci/wcontroller/index.lua`, the standard JSON-RPC authentication handler validates requests by checking:
1. `Cookie: sysauth=<sid>`: Points `sauth.read(sid)` to the active session object in `/tmp/luci-sessions/`.
2. `Authorization: Bearer <token>`: Verifies that the bearer token matches `sessionObject.token`.

By synthesizing these two values from the single `uid` response:
```http
POST /WCGI HTTP/1.1
Host: 192.168.31.1
Content-Type: application/json
Authorization: Bearer 1a2b3c4d5e6f7a8b
Cookie: sysauth=9c0d1e2f3a4b5c6d

{
  "jsonrpc": "2.0",
  "method": "changeUserPassword",
  "params": { ... },
  "id": 1
}
```

The client transitions from the restricted header route to the full administrative JSON-RPC API, bypassing the factory-state gate entirely.
