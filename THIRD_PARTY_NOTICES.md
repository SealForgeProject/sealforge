# SealForge Third-Party Notices

SealForge is licensed under the Apache License 2.0 (see [LICENSE](LICENSE) and
[NOTICE](NOTICE)).

This document lists third-party components that are **distributed at runtime**
with SealForge container images, along with their licenses and where the
corresponding license text lives. Build-time and test-only dependencies are
not distributed and are excluded here — see [THIRD-PARTY-SBOM.md](THIRD-PARTY-SBOM.md)
for the full bill of materials.

For components installed from OS package repositories (Debian/Alpine), the
complete license text is shipped inside the image by the distribution under
`/usr/share/doc/<package>/` (Debian) or `/usr/share/licenses/<package>/`
(Alpine); the paths below point to those locations.

## Worker image (`sealforge-worker-jsign`)

| Component | Version | License | Distributed as | License/notice location |
|---|---|---|---|---|
| Jsign | 7.5 | Apache-2.0 | `/usr/local/bin/jsign.jar` (+ `jsign` wrapper) | `/usr/share/doc/sealforge/jsign/LICENSE.txt` (upstream, unmodified) |
| OpenJDK JRE (headless) | 17.x (Debian) | GPL-2.0+CE | JVM used to run Jsign | `/usr/share/doc/openjdk-17-jre-headless/copyright` |
| osslsigncode | Debian package | GPL-3.0-or-later | `/usr/bin/osslsigncode` (Authenticode verification) | `/usr/share/doc/osslsigncode/copyright` |
| OpenSC / opensc-pkcs11 | 0.27.0-rc1 (source build) | LGPL-2.1+ | PKCS#11 middleware for smart cards/USB tokens | `/usr/share/doc/opensc/copyright`, `/usr/share/doc/opensc-pkcs11/copyright` |
| libccid | Debian package | LGPL-2.1+ | CCID smart-card reader driver | `/usr/share/doc/libccid/copyright` |
| pcscd (pcsc-lite) | Debian package | BSD-3-Clause | PC/SC daemon (USB sidecar path) | `/usr/share/doc/pcscd/copyright` |
| .NET SDK & Runtime | 10.0.x | MIT | Runtime + SDK (SDK required for `dotnet nuget verify --all`) | `/usr/share/doc/sealforge/NOTICE` (dotnet upstream notices) |
| Npgsql | 10.0.x | PostgreSQL License | PostgreSQL ADO.NET provider | [npgsql/npgsql](https://github.com/npgsql/npgsql) |
| Npgsql.EntityFrameworkCore.PostgreSQL | 10.0.x | PostgreSQL License | EF Core provider | [npgsql/efcore.pg](https://github.com/npgsql/efcore.pg) |
| Entity Framework Core | 10.0.x | MIT | ORM | [dotnet/efcore](https://github.com/dotnet/efcore) |
| Pkcs11Interop | 5.3.0 | Apache-2.0 | PKCS#11 managed wrapper (token session open/auth) | NuGet package `LICENSE.txt` |
| System.Security.Cryptography.Pkcs | 10.0.16 | MIT | CMS signature/timestamp verification for NuGet packages | [dotnet/runtime](https://github.com/dotnet/runtime) |

## Shared application libraries (both images)

| Component | Version | License | Distributed as | License/notice location |
|---|---|---|---|---|
| Microsoft.Extensions.Diagnostics.HealthChecks / Hosting.Abstractions / Logging.Console | 10.0.16 | MIT | Health-check, hosting and logging libraries | [dotnet/runtime](https://github.com/dotnet/runtime) |
| AspNetCore.HealthChecks.Npgsql | 9.0.0 | Apache-2.0 | PostgreSQL readiness probe | NuGet package `LICENSE` (Apache-2.0) |
| System.DirectoryServices.Protocols | 10.0.16 | MIT | LDAP bind/search/TLS | [dotnet/runtime](https://github.com/dotnet/runtime) |

## Web image (`sealforge-web`)

| Component | Version | License | Distributed as | License/notice location |
|---|---|---|---|---|
| ASP.NET Core / .NET Runtime | 10.0.x | MIT | Application runtime | [dotnet/aspnetcore](https://github.com/dotnet/aspnetcore) |
| MudBlazor | 9.15.0 | MIT | Admin UI component library | NuGet package metadata (`MIT`) |
| IBM Plex Mono (Regular, Medium woff2) | — | SIL OFL 1.1 | Brand monospace UI typography | `/app/wwwroot/brand/FONT-LICENSE-IBM-PLEX-MONO.txt` |
| Otp.NET | 1.4.1 | MIT | TOTP generation/verification | NuGet package `LICENSE.txt` |
| QRCoder | 1.9.0 | MIT | TOTP enrollment QR codes | NuGet package metadata (`MIT`) |
| Swashbuckle.AspNetCore | 10.3.1 | MIT | OpenAPI/Swagger UI | NuGet package metadata (`MIT`) |
| Npgsql / Npgsql.EntityFrameworkCore.PostgreSQL | 10.0.x | PostgreSQL License | PostgreSQL access | See worker row |

## Notes

- The reverse proxy runs the unmodified Docker Official Nginx image, pinned by
  tag and index digest in the base Compose file. SealForge does not rebuild or
  redistribute that image; its notices are published with the upstream image.
- No vendor PKCS#11 middleware is bundled; deployers mount their own module
  and are responsible for its license.
- Microsoft SignTool is not included (Linux-only worker).
- Third-party components remain under their own licenses; nothing in
  SealForge's Apache-2.0 license re-licenses them.
