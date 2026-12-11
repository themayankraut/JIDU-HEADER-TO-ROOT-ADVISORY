# Reproduction & Verification Methodology

This directory documents the verification protocols used during the security audit of the Jio JIDU6J11 (6J11) and JIDU6101 (6J01) routers and provides safe, offline demonstration tools. The header chain is root-exploitable on the 6J11; the 6J01 shares the header surface but ships the root sink patched. See [`../docs/06-model-compatibility.md`](../docs/06-model-compatibility.md).

---

## 1. Ethical & Safe Testing Protocols

> [!CAUTION]
> **Permitted Hardware Testing Scope**:
> Testing must **ONLY** be conducted on personally owned devices purchased outright through Jio retail channels.
> 
> **NEVER** conduct testing, verification, or script execution on hardware, Customer Premises Equipment (CPE), or Indoor/Outdoor units provided or leased under an active **Jio AirFiber** subscription.

During device security audits, non-destructive verification must always precede destructive testing:

1. **Non-Destructive Protocol Verification (`poc-headermethod.ps1`):**
   - Demonstrates that `RequestMethod` header dispatching is active.
   - Verifies PascalCase requirements (`Admin_Name` / `Admin_Password`).
   - Validates that `409 Conflict` occurs during active sessions and that `ForcedLogin` evicts old sessions.
   - Confirms that `Change_Password` is blocked by the factory reset gate without modifying device state.
   - **Result:** Pure protocol analysis with zero configuration corruption.

2. **Destructive Root Takeover (`poc-header-to-ssh.js`):**
   - Chains the session eviction with OS command injection.
   - Clears `/etc/shadow` root password and spawns Dropbear on port 22.
   - **Warning:** Changes device security posture and administrative credentials permanently. Only suitable for dedicated lab/bench test units.

---

## 2. Safe Local Simulation (`mock_vulnerable_sink.py`)

To evaluate the mathematical and syntactic mechanics of the vulnerability without communicating with physical hardware, run the offline simulator:

```bash
python mock_vulnerable_sink.py
```

### What It Simulates:
1. **Blacklist vs Whitelist Validation:** Evaluates why the developer's negative blacklist (`^[^`\"'|;%s]*$`) allows `${IFS}` and `$()`, while the remediated positive whitelist blocks it immediately.
2. **Command Template Construction:** Demonstrates how `string.format()` generates shell commands vulnerable to subshell evaluation.
3. **Remediated In-Memory Crypto:** Demonstrates safe, in-process HMAC-SHA256 generation using native cryptographic libraries.
