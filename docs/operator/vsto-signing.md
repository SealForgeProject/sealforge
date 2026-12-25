# VSTO / ClickOnce manifest signing

SealForge signs the two XML manifests of a VSTO add-in with the certificate
selected by a signing permission:

- the application manifest (`AddIn.dll.manifest`), including updated payload
  sizes and SHA-256 hashes;
- the deployment manifest (`AddIn.vsto`), including the signed application
  manifest's identity, size, and SHA-256 hash.

Every manifest receives an inner Authenticode license signature and an outer
`StrongNameSignature`, plus a mandatory RFC 3161 SHA-256 timestamp. The
permission must be RSA-based and have **Support VSTO signing** enabled in
Signing Permissions. DLL and EXE payloads are signed by their existing
SealForge jobs before the VSTO job runs; the VSTO job records their final
hashes and does not modify payload bytes.

## Submitting a bundle

Upload the `.vsto.zip` file from **Jobs → New Job** in the Web UI or with the
same multipart `POST /api/v1/jobs` request used for other artifacts
(`artifact=@Addin.vsto.zip`, `assignmentId=<permission>`). Select a permission
whose certificate is RSA and whose **Support VSTO signing** option is enabled.
The downloaded `.vsto.zip` is the verified signed output; non-manifest entries
remain byte-identical to the uploaded bundle.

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

Unsafe paths, duplicate or case-colliding entries, multiple root deployment
manifests, ambiguous manifest references, and missing referenced files are
rejected. Unreferenced regular files are copied byte-for-byte to the output
bundle.

## Windows trust requirements

Signing is not by itself a deployment-trust decision. On each client:

- The token certificate chain must be trusted by Windows. A publicly trusted
  code-signing CA root works automatically; for a private/self-signed token,
  deploy the issuing root and add the signer certificate to **Trusted
  Publishers** (or use your enterprise certificate policy).
- For **Windows Installer local installs**, install the add-in under Program
  Files with the `file:///.../AddIn.vsto|vstolocal` registration. The MSI
  deployment is granted FullTrust, and the signed manifests must still resolve
  their publisher certificate; keep the token certificate trusted.
- For **ClickOnce publish installs**, use a trusted deployment location and
  either deploy the certificate to Trusted Publishers or let users make a
  ClickOnce trust decision (inclusion list). Configure the Office ClickOnce
  trust prompt policy for your organization as needed.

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
