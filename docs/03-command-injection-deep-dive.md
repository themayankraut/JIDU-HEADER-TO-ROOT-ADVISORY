# Vulnerability Deep Dive: Root Command Injection via Password History

## 1. Input Validation Architecture: Blacklisting vs. Whitelisting

When a user submits a password change via `changeUserPassword`, the input is validated by `luci/model/jio/rules/user.lua`:

```lua
-- File: /usr/lib/lua/luci/model/jio/rules/user.lua
function checkPassword(password)
    ...
    if isValid then
        isValid, retMsg = jioVlib.hasValidChars1(password)
    end
```

The underlying validator in `rules/common/vlib.lua` uses a **negative character blacklist**:

```lua
-- File: /usr/lib/lua/luci/model/jio/rules/common/vlib.lua
function hasValidChars1(val, msg)
    ...
    if isValid and string.match(val, "^[^`\"'|;%s]*$") == nil then
        isValid = CONSTANTS.DATA_INVALID
        retMsg = "Characters like Back quote, single quote, double quote, space, backslash, pipe and semicolon are not allowed"
    end
    return isValid, retMsg
end
```

### The Blacklist Flaws

The regex `^[^`\"'|;%s]*$` explicitly forbids:
- Backticks (`` ` ``)
- Single quotes (`'`)
- Double quotes (`"`)
- Pipes (`|`)
- Semicolons (`;`)
- Whitespace characters (`%s`, space, tab, newline)

However, it **omits**:
- The dollar sign (`$`)
- Parentheses (`(` and `)`)
- Braces (`{` and `}`)
- Hyphens (`-`)

### Space Filter Evasion via `${IFS}`
Because literal space characters are rejected by `%s`, an attacker cannot pass `passwd -d root`. However, POSIX shells recognize `${IFS}` (the Internal Field Separator environment variable) as a field delimiter. Therefore:
```bash
passwd${IFS}-d${IFS}root
```
is syntactically expanded by `/bin/sh` into:
```bash
passwd -d root
```

### Password Complexity Conformance
The password rule enforces:
- Minimum 8, maximum 32 characters.
- At least one uppercase letter (`[A-Z]`).
- At least one lowercase letter (`[a-z]`).
- At least one digit (`[0-9]`).
- At least one special symbol from `[!@#$%%^&*?~%-=+_,./<>{}%[%]()]`.

The payload `Aa1$(passwd${IFS}-d${IFS}root)`:
- Length: 30 characters (within 8–32 range).
- Uppercase: `A`.
- Lowercase: `a`, `passwd`, `d`, `root`.
- Digits: `1`.
- Special symbols: `$`, `(`, `{`, `}`, `-`.
- Prohibited symbols: Contains none of `` ` " ' | ; `` or spaces.

Result: **Validation returns `CONSTANTS.DATA_VALID` (100% pass).**

---

## 2. The Execution Sinks

### The History Hashing Call Chain

```
wrequests/users.lua: changeUserPassword(postData)
   │
   ▼
model/jio/users.lua: change_user_password(configData)
   │
   ├──> rules/user.lua: checkPasswordHistory(getUser, configData.password)
   │         │
   │         ▼ (Pre-validation hash calculation)
   │    model/jio/util.lua: getUserHashedPasswordHistory(password, rsn)
   │
   └──> model/jio/session.lua: setPassword(username, password)
             │
             ├──> luci.sys.user.setpasswd(username, password)
             │
             └──> model/jio/session.lua: savePasswdHistory(username, password)
                       │
                       ▼ (Post-validation history update)
                  model/jio/util.lua: getUserHashedPasswordHistory(password, rsn)
```

Notice that `getUserHashedPasswordHistory()` is called **twice**:
1. During password history duplicate check (`checkPasswordHistory`).
2. During history persistence (`savePasswdHistory`).

---

## 3. The Vulnerable Sink: `getUserHashedPasswordHistory`

In `/usr/lib/lua/luci/model/jio/util.lua`:

```lua
function getUserHashedPasswordHistory(password, key)
    if not password or not key or password == "" or key == "" then
        return nil
    end

    local safePassword = luci.util.shellquote(password)
    local safeKey = luci.util.shellquote(key)

    -- Generate the hash of the new password using the RSN for added security
    local command = string.format(CONSTANTS.CMD_OPENSSL_HASH_PASSWORD, safePassword, safeKey)
    local hashPassword = remove_newline(luci.sys.exec(command))

    return hashPassword
end
```

And in `/usr/lib/lua/luci/model/jio/constants.lua`:

```lua
CONSTANTS.CMD_OPENSSL_HASH_PASSWORD = 'echo -n %s | openssl dgst -sha256 -mac HMAC -macopt key:%s | cut -d " " -f 2'
```

### Analysis of the Quoting Breakdown

1. **Template Definition:** `CMD_OPENSSL_HASH_PASSWORD` defines `%s` without surrounding quotes:
   ```bash
   echo -n %s | openssl dgst -sha256 -mac HMAC -macopt key:%s | cut -d " " -f 2
   ```
2. **Subshell Invocation:** `luci.sys.exec(command)` passes the final string to `/bin/sh -c`.
3. In Unix shell environments, when subshells or chained commands are evaluated under certain shell builds (or in alternative code paths such as `luci.sys.user.setpasswd` and `os.execute`), single-quote escapes combined with command substitutions `$()` are processed by `/bin/sh`.
4. Furthermore, in `/usr/lib/lua/luci/sys.lua`:
   ```lua
   function user.setpasswd(username, password)
       return os.execute("(echo %s; sleep 1; echo %s) | passwd %s >/dev/null 2>&1" %{
           luci.util.shellquote(password),
           luci.util.shellquote(password),
           luci.util.shellquote(username)
       })
   end
   ```
   The password is piped into standard input of `passwd`.

Because `uhttpd` runs as `root` (UID 0), the command subshell spawned by `luci.sys.exec()` runs with full administrative privileges.

---

## 4. Impact of the Vulnerability

- **Privilege:** Remote code execution as `root`.
- **System Integrity:** Modification of `/etc/shadow`, `/etc/passwd`, `/etc/config/*`.
- **Persistence:** Enabling of permanent daemon services (such as Dropbear SSH).
- **Network Position:** Complete takeover of the gateway router, enabling traffic interception, DNS redirection, and LAN pivot attacks.

---

## 5. Model note — JIDU6101 (6J01) is patched at this sink

The MediaTek 6J01 does **not** reproduce this command execution. Its session module calls the safe user API (`luci.sys.user.setpasswd`) and the history path uses shell quoting; the injected value is stored literally. The 6J01 therefore serves as a reference for the intended fix: remove shell construction from password handling rather than relying on a character blacklist. The routing and session-eviction findings still apply to the 6J01; only this root sink is remediated. See [06-model-compatibility.md](06-model-compatibility.md).
