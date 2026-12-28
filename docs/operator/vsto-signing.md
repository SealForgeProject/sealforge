# VSTO / ClickOnce manifest signing

SealForge signs the two XML manifests of a VSTO add-in with the certificate
selected by a signing permission:

- the application manifest (`AddIn.dll.manifest`), including updated payload
  sizes and SHA-256 hashes;
- the deployment manifest (`AddIn.vsto`), including the signed application
  manifest's identity, size, and SHA-256 hash.

Every manifest receives an inner Authenticode license signature and an outer
`StrongNameSignature`, plus a mandatory RFC 3161 SHA-256 timestamp. The
permission's certificate must be RSA; a non-RSA certificate (for example ECDSA)
is rejected at submission. The Signing Permissions screen shows a warning when
a permission uses a non-RSA certificate. DLL and EXE payloads are signed by
their existing SealForge jobs before the VSTO job runs; the VSTO job records
their final hashes and does not modify payload bytes.

## Prerequisites

- A registered token with a **Timestamp authority** URL configured under
  Admin → Tokens → Details. The timestamp is mandatory for VSTO and must use
  RFC 3161 with SHA-256; an empty, unreachable, or non-SHA-256 TSA fails the
  job (`VSTO_TIMESTAMP_FAILED`). The timestamp chain is verified against the
  timestamp trust bundle (see [CA trust store](trust-store.md)).
- A signing permission whose certificate is RSA. Permissions with a non-RSA
  certificate (for example ECDSA) can still sign `.exe`, `.dll`, `.msi`, and
  `.nupkg` artifacts, but a `.vsto.zip` submission is rejected with
  `400 Bad Request` before any job is created. The Signing Permissions screen
  shows a warning for such certificates.

## Submitting a bundle

Upload the `.vsto.zip` file from **Jobs → New Job** in the Web UI or with the
same multipart `POST /api/v1/jobs` request used for other artifacts
(`artifact=@Addin.vsto.zip`, `assignmentId=<permission>`). Select a permission
whose certificate is RSA; a non-RSA certificate is rejected with
`400 Bad Request` before any job is created. The downloaded `.vsto.zip` is the
verified signed output; non-manifest entries remain byte-identical to the
uploaded bundle.

The [SealForge CLI](https://github.com/SealForgeProject/cli) supports the same
bundle (`sealforge sign AddIn.vsto.zip --in-place`); its
[VSTO / ClickOnce guide](https://github.com/SealForgeProject/cli/blob/main/docs/vsto.md)
covers payload pre-signing, MSBuild publish, and packing.

## Bundle layout

Upload one file named `<name>.vsto.zip`. It contains one active deployment
manifest (`.vsto`), its referenced application manifest, and the referenced
local payload files. The following layouts are supported:

- **Local / WiX install layout** — `AddIn.vsto`, `AddIn.dll.manifest`, and the
  payload files in one directory tree (`vstolocal` registry entry).
- **ClickOnce publish layout** — the root deployment manifest referencing an
  application manifest under `Application Files/...`; Windows path separators
  in manifest references and `mapFileExtensions` physical `.deploy` suffixes
  are handled. Other published versions or files are preserved unchanged.

ZIP entry names must use forward slashes. Entries with backslashes, drive
letters, absolute or non-normalized paths, symlinks, duplicate or case-colliding
entries, multiple root deployment manifests, ambiguous manifest references, and
missing referenced files are rejected before a job is queued (`400 Bad
Request`). Unreferenced regular files are copied byte-for-byte to the output
bundle. Bundle limits are 10,000 ZIP entries, 2 GiB total uncompressed size,
1 GiB per entry, and 16 MiB per manifest. Windows PowerShell 5.1
`Compress-Archive` can write backslash entry names; use the CLI's
`samples/vsto/pack-vsto.ps1` (or any forward-slash ZIP writer).

## Failure codes

A queued `.vsto.zip` job reports these `errorCode` values on failure (see the
[API reference](../developer/api.md) for details):

| `errorCode` | Meaning |
|---|---|
| `VSTO_BUNDLE_INVALID` | The bundle layout, manifest XML, or referenced manifests are not a valid VSTO/ClickOnce bundle |
| `VSTO_LIMIT_EXCEEDED` | The bundle exceeds an archive or manifest size/entry limit |
| `VSTO_CERTIFICATE_NOT_RSA` | The certificate cannot sign VSTO manifests because it is not an RSA certificate (normally rejected at submission with `400`; worker defense in depth) |
| `VSTO_TIMESTAMP_FAILED` | The mandatory RFC 3161 SHA-256 timestamp could not be obtained or verified |
| `VSTO_MANIFEST_SIGN_FAILED` | The application or deployment manifest signature could not be produced |
| `VSTO_VERIFICATION_FAILED` | The signed bundle failed worker verification; the output is not downloadable |

## Windows trust requirements

Signing is not by itself a deployment-trust decision. On each client:

- The token certificate chain must be trusted by Windows. A publicly trusted
  code-signing CA root works automatically; for a private or self-signed token,
  deploy the issuing root to **Trusted Root Certification Authorities** and add
  the signer certificate to **Trusted Publishers** (or use your enterprise
  certificate policy). A self-signed token certificate goes into both stores.
- For **Windows Installer local installs**, install the add-in under Program
  Files with the `file:///.../AddIn.vsto|vstolocal` registration. The MSI
  deployment is granted FullTrust, and the signed manifests must still resolve
  their publisher certificate; keep the token certificate trusted.
- For **ClickOnce publish installs**, use a trusted deployment location and
  either deploy the certificate to Trusted Publishers or let users make a
  ClickOnce trust decision (inclusion list). With the certificate chain trusted
  as a root but not yet in Trusted Publishers, the installer shows the
  certificate's publisher name (for example the certificate common name) with
  an Install / Don't Install prompt; with the certificate in Trusted Publishers
  the installation completes without a publisher prompt. Windows Add/Remove
  Programs shows the `publisher` value from the project manifest. Configure the
  Office ClickOnce trust prompt policy for your organization as needed.

The temporary Visual Studio build certificate used during MSBuild is removed
and replaced by the SealForge token certificate during signing; never deploy
the temporary certificate.

## Manual verification on Windows

To check a signed bundle on Windows, use `mage.exe -Verify` from the Windows SDK
with .NET Framework 4.7 or later (`mage -Verify AddIn.dll.manifest`,
`mage -Verify AddIn.vsto`). Note that `mage -Verify` reports its
result in the output text, not in the exit code: it exits with 0 both for
`Manifest has a valid signature.` and for `Manifest does not have a valid
signature.` Always check the output text; never rely on the exit code alone.

`mage -Verify` covers only the manifest XML signature and its timestamp. It
does not verify payload sizes or SHA-256 hashes, the license `ManifestInformation`
hash, the publisher identity, or the certificate chain. SealForge runs those
checks in the worker before a job becomes downloadable, so `mage` is a Windows
compatibility check, not the integrity check of the signed output.

The repository's `.github/workflows/vsto-windows-validation.yml` runs this
`mage.exe` check on a generated signed fixture (plus a tampered-manifest
negative test) as a job of the `CI` workflow on every push and pull request
(and therefore gates releases); it can also be dispatched manually.
