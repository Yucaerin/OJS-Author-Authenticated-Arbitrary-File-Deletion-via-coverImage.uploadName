# OJS — Author-Authenticated Arbitrary File Deletion via `coverImage.uploadName`

> **Security Research / Responsible Disclosure**
>
> A path traversal issue in the handling of publication cover-image metadata can allow an authenticated low-privileged Author to influence a filesystem deletion path outside the intended upload directory.
>
> **CVE:** Pending  
> **Status:** Research / disclosure draft  
> **Impact:** Arbitrary file deletion; potential application-wide denial of service  
> **Required privilege:** Author

---

## 🐛 Vulnerability Summary

Open Journal Systems (OJS) contains a security-sensitive data flow around the `coverImage.uploadName` publication setting.

The research PoC indicates that when a publication update supplies a `coverImage` object without a `temporaryFileId`, the supplied value can reach the stored publication metadata without the same validation normally associated with an uploaded file.

When the cover image is subsequently removed, the stored `uploadName` is used to construct the path passed to the filesystem deletion routine.

This creates the following trust-boundary violation:

```text
Author-controlled metadata
        │
        ▼
coverImage.uploadName
        │
        ▼
Publication settings
        │
        ▼
Cover-image removal
        │
        ▼
Filesystem path construction
        │
        ▼
File deletion
```

If traversal sequences are accepted, the deletion operation can escape the intended publication directory.

---

## 🎯 Affected Component

| Field | Value |
|---|---|
| Software | Open Journal Systems (OJS) |
| Component | Publication / Cover Image REST API |
| Parameter | `coverImage.uploadName` |
| Required privilege | Authenticated Author |
| Vulnerability class | Path Traversal → Arbitrary File Deletion |
| CWE | CWE-22, CWE-73 |
| CVE | Pending |
| Verified impact | Arbitrary deletion within the OJS process's filesystem permissions |
| RCE | **Not claimed as an intrinsic consequence; deployment-dependent chaining would require separate validation** |

### Version Scope

The original research notes referenced OJS 3.3.x–3.5.x. This README deliberately does **not** claim that every release in those branches is vulnerable without version-by-version verification.

OJS currently has multiple maintained release lines, and PKP's security policy should be consulted when determining support and remediation status. citeturn0search1

**Tested versions:** Add only versions that have been independently verified.

---

## 🔍 Root Cause

The issue consists of two related conditions.

### 1. 📝 User-Controlled `uploadName` Can Reach Stored Metadata

The research identified a code path in which the absence of `temporaryFileId` causes the supplied value to continue through the publication metadata handling path.

Conceptually:

```php
if (empty($value['temporaryFileId'])) {
    return $value;
}
```

The security problem is that `uploadName` is treated as trusted file metadata even though the value can originate from an API request.

The expected invariant should be:

```text
uploadName = server-controlled file identifier/name
```

but the vulnerable flow allows:

```text
uploadName = API-controlled string
```

That difference becomes security-sensitive when the value is later consumed by a filesystem operation.

---

### 2. 🗑️ Stored `uploadName` Reaches File Deletion

When a cover image is removed, the previous `uploadName` is retrieved and passed into the public-file deletion flow.

Conceptually:

```text
publication metadata
        │
        ▼
oldValue['uploadName']
        │
        ▼
removeContextFile(contextId, fileName)
        │
        ▼
deleteByPath(path)
        │
        ▼
file_exists(path)
        │
        ▼
unlink(path)
```

The critical missing security property is a canonical-path boundary check confirming that the resolved target remains inside the permitted publication directory.

---

# 💣 Attack Flow

```text
┌──────────────────────────────────────────────────────┐
│                 Authenticated Author                 │
└──────────────────────────┬───────────────────────────┘
                           │
                           ▼
              Publication metadata update
                           │
                           ▼
                 coverImage.uploadName
                           │
                           ▼
                Stored publication value
                           │
                           ▼
                 Cover image removal
                           │
                           ▼
                 Filesystem deletion
                           │
                           ▼
              Path escapes intended directory
                           │
                           ▼
               Arbitrary file deletion
```

The vulnerability does **not** require administrative privileges according to the supplied research.

---

## 🧪 Safe Verification

The safest validation method is to use a disposable canary file in an authorized test environment.

The verification objective is:

```text
Create canary
     │
     ▼
Reference canary through the vulnerable
cover-image metadata flow
     │
     ▼
Trigger cover-image removal
     │
     ▼
Verify canary is no longer accessible
```

A successful canary deletion demonstrates that the filesystem operation is not constrained to the expected upload directory.

**Do not use configuration files, application source files, logs, or system files as verification targets.**

---

# 💥 Security Impact

The primary confirmed security impact is **arbitrary file deletion subject to the filesystem permissions of the OJS process**.

Potential consequences include:

| Impact | Description |
|---|---|
| Arbitrary File Deletion | Files outside the intended publication directory may be removed |
| Application DoS | Required application resources can be deleted |
| Configuration Damage | Configuration files may become unavailable |
| Selective Functionality Loss | Deleting application resources can break individual features |
| Data Integrity Impact | Files maintained by the application may be destroyed |
| Potential Chaining | Additional vulnerabilities may increase the impact |

### ⚠️ Important distinction

Deleting a sensitive configuration file can cause a severe denial-of-service condition, but **file deletion alone should not automatically be described as RCE**.

Any claim of:

```text
Author → File Deletion → Reinstall → Admin → RCE
```

must be independently demonstrated for the exact OJS version, installation workflow, filesystem permissions, and deployment configuration.

---

# 🔬 Technical Analysis

## 🔄 Data Flow

```text
HTTP request
    │
    ▼
Publication API
    │
    ▼
coverImage
    │
    └── uploadName
           │
           ▼
     publication metadata
           │
           ▼
      deletion handler
           │
           ▼
     PublicFileManager
           │
           ▼
       deleteByPath()
           │
           ▼
       unlink()
```

The core security boundary is between:

```text
application metadata
```

and:

```text
filesystem path
```

A value crossing that boundary must be treated as untrusted unless it has been generated and validated by the application.

---

# 🚫 Why `basename()` Alone Is Not Enough

A superficial fix such as:

```php
$fileName = basename($fileName);
```

may reduce obvious `../` traversal but should not be considered the primary security boundary.

A stronger design is:

1. Resolve the candidate path.
2. Resolve the permitted base directory.
3. Verify that the candidate remains inside the permitted directory.
4. Reject everything else.
5. Perform the deletion only after the boundary check.

Conceptually:

```text
candidate
   │
   ▼
canonical path
   │
   ├── inside allowed directory ──► DELETE
   │
   └── outside allowed directory ─► REJECT
```

The implementation must also account for symlinks, nonexistent paths, platform-specific path handling, and race conditions.

---

# 🛠️ Remediation

## 1. 🚧 Do Not Accept `uploadName` as an Arbitrary Path

When `temporaryFileId` is absent, the API should not allow the client to replace the existing server-controlled filename.

A safer model is:

```text
Client
  │
  └── updates altText / metadata
          │
          ▼
Server preserves existing uploadName
```

rather than:

```text
Client
  │
  └── supplies uploadName
          │
          ▼
Server stores it
```

---

## 2. 🧱 Enforce a Filesystem Boundary

Before deleting a file:

```text
allowedBase = canonical publication directory
candidate   = canonical requested file

if candidate is outside allowedBase:
    reject
```

This should be enforced at the filesystem boundary even if earlier validation exists.

---

## 3. 🪪 Validate File Identity

Where practical, store an internal file identifier rather than a filesystem path:

```text
cover_image_id = 12345
```

The server can then resolve that identifier to the correct file.

This prevents API consumers from selecting arbitrary filesystem locations.

---

## 4. 🛡️ Defense in Depth

Validation should exist at multiple layers:

```text
API validation
      ↓
Repository validation
      ↓
File-manager path boundary
      ↓
Filesystem permissions
```

A single string filter should not be the only protection for a destructive filesystem operation.

---

# 👀 Detection & Monitoring

Administrators can investigate:

- Unexpected `coverImage.uploadName` values
- Traversal sequences in publication API requests
- Cover-image updates immediately followed by deletion
- Unexpected filesystem deletions performed by the web-server account
- OJS errors caused by missing application files
- Unexpected changes to files outside publication upload directories

A useful defensive detection strategy is to alert when publication metadata contains values that resemble filesystem paths rather than ordinary uploaded-file names.

---

# 🚨 Severity

The final CVSS score should be calculated only after confirming:

- Exact affected versions
- Required privileges
- Whether self-registration is enabled
- Filesystem permissions of the OJS process
- Whether arbitrary deletion is reproducible in supported deployments
- Whether the issue affects confidentiality, integrity, availability, or multiple security scopes

This README therefore intentionally leaves the **final CVSS score as pending** rather than publishing an unverified numeric score.

---

# 📢 Disclosure Status

```text
[+] Vulnerability identified
[+] Source-level behavior documented
[+] Safe canary-based verification available
[ ] Vendor confirmation
[ ] Fixed version confirmed
[ ] CVE assigned
```

PKP's security policy requests private vulnerability reports through its security contact and describes a coordinated disclosure process after a fix is available. citeturn0search1

---

# 📅 Timeline

| Date | Event |
|---|---|
| 2026-08-28 | Vulnerability research / source-code analysis |
| 2026-08-28 | Path traversal behavior identified |
| 2026-08-28 | Safe canary deletion reported as reproducible |
| TBD | Vendor notification |
| TBD | Vendor acknowledgement |
| TBD | Fix / advisory |
| TBD | CVE assignment |
| TBD | Public disclosure |

---

# 🕵️ Researcher

**[Yucaerin](https://yucaerin.dev/)**

Security research and vulnerability analysis.

---

# 📚 References

- [PKP OJS](https://github.com/pkp/ojs)
- [OJS 3.5.0 Release Notes](https://github.com/pkp/ojs/blob/main/docs/release-notes/README-3.5.0)
- [PKP Security Policy](https://github.com/pkp/ojs/blob/main/SECURITY.md)
- [PKP Secure Your System Guide](https://github.com/pkp/pkp-docs/blob/main/admin-guide/en/securing-your-system.md)
- [CWE-22 — Path Traversal](https://cwe.mitre.org/data/definitions/22.html)
- [CWE-73 — External Control of File Name or Path](https://cwe.mitre.org/data/definitions/73.html)

---

# ⚠️ Disclaimer

This material is provided for authorized security research, vulnerability analysis, and remediation.

Only test systems for which you have explicit authorization.

The verification methodology should use disposable test files and should avoid modifying application configuration, source code, user data, or system files.
