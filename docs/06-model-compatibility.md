# 06 — Model Compatibility: JIDU6J11 (6J11) and JIDU6101 (6J01)

This advisory was originally validated on the Qualcomm JIDU6J11. The same LuCI
web surface exists on the MediaTek JIDU6101 ("6J01"), but the root sink is
patched there. This page records the exact per-model status so the advisory,
tooling, and remediation advice are not misapplied.

---

## 1. Summary matrix

| Property | JIDU6J11 (6J11) | JIDU6101 (6J01) |
| :--- | :--- | :--- |
| SoC | Qualcomm IPQ9574 (ARM) | MediaTek MT7986a (AArch64) |
| Firmware tested | `JIO_JIDU6J11_R3.2.6` (`6j11 3.2.6`) | `ARCNJIO_JIDU6101_R3.2.6` (`6j01 3.2.6`) |
| Web server / endpoint | `uhttpd`, `POST /WCGI` | `uhttpd`, `POST /WCGI` |
| `HTTP_REQUESTMETHOD` dispatch (F-01) | **Present** | **Present** |
| `ForcedLogin` eviction (F-02) | **Present** | **Present** |
| Composite `uid` token bridge | **Works** | **Works** |
| `savePasswdHistory` shell injection (F-03) | **Vulnerable** | **Patched** |
| Result of full chain | **Root shell** | **No root via this chain** |
| TR-069 chain (SECADV-2026-JIDU-002) | Vulnerable | **Vulnerable** |

---

## 2. JIDU6101 (6J01) — what was verified

### 2.1 The header surface is present

A factory-reset 6J01 answers `preLogin` normally:

```json
{
  "jsonrpc": "2.0",
  "method": "preLogin",
  "params": {},
  "id": 1
}
```

```json
{
  "message": "Pre login details received.",
  "code": "OK_PRELOGIN",
  "status": "OK",
  "results": {
    "factoryDefault": true,
    "deviceMode": "mod",
    "productType": "IDU",
    "isRetail": false
  }
}
```

`RequestMethod: Login` with the factory credentials then succeeds and returns a
composite `uid`:

```json
{
  "DeviceState": "1",
  "uid": "<token>-<sid>",
  "Response_Code": "200",
  "Result": "OK"
}
```

So the alternate dispatch (F-01), the eviction behaviour (F-02), and the token
format are all still present on the 6J01. This is why the routing fixes remain
relevant to both lineups.

### 2.2 The root sink is patched

The 6J01's `luci.model.jio.session.setPassword` uses
`luci.sys.user.setpasswd` instead of the vulnerable `os.execute` construction,
and its password-history helper is shell-quoted. A `changeUserPassword` request
containing `$(…)` therefore stores the literal string; it does not execute.
This was confirmed directly against the 6J01 backend: the vulnerable
`os.execute` path is absent, and the injected payload does not create the
marker file that the same payload creates on the 6J11.

**Consequence:** Stage 3 of the exploit chain fails on the 6J01. No root shell
is obtained through this advisory, regardless of header/session tricks.

### 2.3 Factory-state nuance

On a freshly reset 6J01, `factoryDefault` is `true` and the session object is
written with `status = false` (the firmware gates session validity on
`factoryState ~= 1`). Standard JSON-RPC calls therefore return `401` until the
unit leaves factory state. This is orthogonal to the patched sink: even after
the session becomes usable, `changeUserPassword` does not execute a command.

---

## 3. What this means for the two advisories

* **SECADV-2026-JIDU-001 (this repository):** applies to the **6J11**. The 6J01
  shares the routing and session weaknesses but is **not** root-exploitable
  through the password sink.
* **SECADV-2026-JIDU-002 (TR-069):** applies to **both** models. The shared
  `cwmpc` agent contains both the username `sed` injection and the sticky
  `eDownload_status` gate; the chain was reproduced on the 6J01 without any
  WebUI bootstrap.

The two advisories are independent by construction and now by hardware: the
6J01 is patched for the WebUI chain and still fully vulnerable to the CWMP
chain. Fixing one does not remediate the other on either model.

---

## 4. Reset / factory-state note

A factory reset restores the admin credentials and clears laboratory artifacts,
but it does **not** change the firmware. A reset 6J01 remains
`ARCNJIO_JIDU6101_R3.2.6` and therefore remains patched for this chain. The
header login still works; the root sink still does not.

---

## 5. Tooling implication

A model-adaptive flasher must not assume that the header bootstrap yields root
on every unit. On the 6J01, the header path can authenticate but cannot open
SSH; the CWMP chain (SECADV-2026-JIDU-002) is the applicable root path there.
Conversely, the 6J11 supports both paths. Detect the platform before selecting
the bootstrap, and treat a successful header login as proof of the routing
surface only — not of root.
