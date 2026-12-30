SealForge Software Bill of Materials (SBOM)
============================================
Version: V1.1.3
Generated: December 2026

This document lists third-party components used in SealForge V1.1.3
container images, split by image (worker, web, nginx). Test/build-only
dependencies are listed separately at the end.

License texts for OS packages ship inside the images under
/usr/share/doc/<package>/ (Debian) or /usr/share/licenses/<package>/
(Alpine). NuGet package licenses are embedded in the packages themselves.
SealForge's own legal files (LICENSE, NOTICE, THIRD_PARTY_NOTICES.md) are
copied into every image under /usr/share/doc/sealforge/.

=== Worker image (sealforge-worker-jsign) — Runtime Dependencies ===

1. Jsign 7.5
   - Purpose: Code signing tool (Authenticode)
   - License: Apache License 2.0
   - Source: https://github.com/ebourg/jsign
   - Copyright: Emmanuel Bourg and contributors
   - CPE: cpe:2.3:a:ebourg:jsign:7.5:*:*:*:*:*:*:*
   - Upstream license text: /usr/share/doc/sealforge/jsign/LICENSE.txt

2. OpenJDK 17 JRE (headless, Debian package openjdk-17-jre-headless)
   - Purpose: Java runtime required by Jsign
   - License: GPLv2+CE (Classpath Exception)
   - Source: https://openjdk.org/
   - Debian copyright: /usr/share/doc/openjdk-17-jre-headless/copyright

3. osslsigncode (Debian package)
   - Purpose: Authenticode signer-chain and timestamp-chain verification for
     EXE, DLL, and MSI artifacts
   - License: GPL-3.0-or-later
   - Source: https://github.com/mtrojnar/osslsigncode
   - Debian copyright: /usr/share/doc/osslsigncode/copyright

4. OpenSC + opensc-pkcs11 (0.27.0-rc1 source build in the worker image)
   - Purpose: PKCS#11 middleware for smart cards / USB tokens (opensc-pkcs11
     provides the default module the worker scans; additional vendor modules
     are listed in the Admin UI setting "pkcs11.modules")
   - License: LGPL-2.1+
   - Source: https://github.com/OpenSC/OpenSC/tree/0.27.0-rc1
   - Debian copyright: /usr/share/doc/opensc/copyright,
     /usr/share/doc/opensc-pkcs11/copyright

5. libccid + pcscd (Debian packages)
   - Purpose: CCID smart-card reader driver and PC/SC daemon for the physical
     USB-token path (pcscd sidecar)
   - License: LGPL-2.1+ (libccid), BSD-3-Clause (pcscd/pcsc-lite)
   - Source: https://github.com/LudovicRousseau/CCID,
     https://github.com/LudovicRousseau/PCSC
   - Debian copyright: /usr/share/doc/libccid/copyright,
     /usr/share/doc/pcscd/copyright

6. .NET SDK + Runtime 10.0.x (mcr.microsoft.com/dotnet/sdk:10.0)
   - Purpose: Application runtime; SDK required for `dotnet nuget verify --all`
   - License: MIT
   - Source: https://github.com/dotnet/runtime
   - Copyright: .NET Foundation and contributors

7. Entity Framework Core 10.0.16
   - Purpose: ORM for PostgreSQL data access (worker DB role)
   - License: MIT
   - Source: https://github.com/dotnet/efcore
   - Copyright: .NET Foundation and contributors

8. Npgsql 10.0.x
   - Purpose: PostgreSQL ADO.NET provider
   - License: PostgreSQL License
   - Source: https://github.com/npgsql/npgsql
   - Copyright: The Npgsql Development Team

9. Npgsql.EntityFrameworkCore.PostgreSQL 10.0.4
   - Purpose: EF Core provider for PostgreSQL
   - License: PostgreSQL License
   - Source: https://github.com/npgsql/efcore.pg
   - Copyright: The Npgsql Development Team

10. Pkcs11Interop 5.3.0
    - Purpose: Managed .NET wrapper used to open and authenticate PKCS#11
      token sessions before signing
    - License: Apache License 2.0
    - Source: https://github.com/Pkcs11Interop/Pkcs11Interop
    - Copyright: The Pkcs11Interop Project

11. System.Security.Cryptography.Pkcs 10.0.16
    - Purpose: CMS signature and timestamp verification for NuGet packages
    - License: MIT
    - Source: https://github.com/dotnet/runtime
    - Copyright: .NET Foundation and contributors

=== Shared application libraries (distributed in both images) ===

12. Microsoft.Extensions.Diagnostics.HealthChecks, Hosting.Abstractions,
    Logging.Console 10.0.16
    - Purpose: Health-check contracts, host abstractions and console logging
    - License: MIT
    - Source: https://github.com/dotnet/runtime
    - Copyright: .NET Foundation and contributors

13. AspNetCore.HealthChecks.Npgsql 9.0.0
    - Purpose: PostgreSQL readiness probe for the health endpoints
    - License: Apache License 2.0
    - Source: https://github.com/Xabaril/AspNetCore.Diagnostics.HealthChecks
    - Copyright: Xabaril contributors

14. System.DirectoryServices.Protocols 10.0.16
    - Purpose: LDAP bind, search and TLS transport
    - License: MIT
    - Source: https://github.com/dotnet/runtime
    - Copyright: .NET Foundation and contributors

=== Web image (sealforge-web) — Runtime Dependencies ===

15. ASP.NET Core / .NET Runtime 10.0.x (mcr.microsoft.com/dotnet/aspnet:10.0)
    - Purpose: Web framework for SealForge.Web (REST API + Admin UI)
    - License: MIT
    - Source: https://github.com/dotnet/aspnetcore
    - Copyright: .NET Foundation and contributors

16. Entity Framework Core 10.0.16
    - Purpose: ORM for PostgreSQL data access
    - License: MIT
    - Source: https://github.com/dotnet/efcore
    - Copyright: .NET Foundation and contributors

17. Npgsql 10.0.x / Npgsql.EntityFrameworkCore.PostgreSQL 10.0.4
    - Purpose: PostgreSQL access from the web app
    - License: PostgreSQL License
    - Source: https://github.com/npgsql/npgsql, https://github.com/npgsql/efcore.pg

18. MudBlazor 9.15.0
    - Purpose: Admin UI component library (Blazor)
    - License: MIT
    - Source: https://github.com/MudBlazor/MudBlazor

19. Otp.NET 1.4.1
    - Purpose: TOTP generation and verification (MFA)
    - License: MIT
    - Source: https://github.com/kspearrin/Otp.NET
    - Copyright: Kyle Spearrin

20. QRCoder 1.9.0
    - Purpose: TOTP enrollment QR code rendering
    - License: MIT
    - Source: https://github.com/codebude/QRCoder

21. Swashbuckle.AspNetCore 10.3.1
    - Purpose: OpenAPI document + Swagger UI (API docs page)
    - License: MIT
    - Source: https://github.com/domaindrivendev/Swashbuckle.AspNetCore

22. IBM Plex Mono (plex-mono-regular.woff2, plex-mono-medium.woff2)
    - Purpose: Brand monospace typography in the Web UI
    - License: SIL Open Font License 1.1
    - Source: https://github.com/IBM/plex
    - Copyright: Copyright © 2017 IBM Corp. with Reserved Font Name "Plex"
    - License text: /app/wwwroot/brand/FONT-LICENSE-IBM-PLEX-MONO.txt

=== Nginx image (sealforge-nginx) — Runtime Dependencies ===

23. nginx (Alpine package, base image nginx:1.30.8-alpine)
    - Purpose: Reverse proxy / HTTPS termination
    - License: BSD-2-Clause
    - Source: https://nginx.org/

24. OpenSSL 3.5.7, coreutils 9.11, gettext 1.0 (Alpine packages)
    - Purpose: TLS, cert date parsing, envsubst config templating
    - License: Apache-2.0 (OpenSSL), GPL-3.0-or-later (coreutils),
      GPL-3.0-or-later AND LGPL-2.1-or-later AND MIT (gettext)
    - License location: declared in apk package metadata; Alpine ships
      license files under /usr/share/licenses/<package>/ when present
      (nginx's own license file is shipped there)

=== Infrastructure (Compose, not built images) ===

25. PostgreSQL 18 (Docker image: postgres:18-alpine)
    - Purpose: Database for job/audit/user/config storage
    - License: PostgreSQL License
    - Source: https://www.postgresql.org/

=== Test / Build Dependencies (Not in Production Images) ===

26. xUnit.net 2.9.3
    - License: Apache 2.0

27. Microsoft.NET.Test.Sdk 18.13.0
    - License: MIT

28. coverlet.collector 10.1.1
    - License: MIT

29. Microsoft.EntityFrameworkCore.InMemory 10.0.16
    - License: MIT

30. bUnit 2.15.2
    - License: MIT
    - Note: pulls AngleSharp transitively (test-only, ~1.2.0); AngleSharp is
      NOT a direct dependency of any SealForge project and is not distributed
      in any production image.

31. Testcontainers.PostgreSql 4.17.0
    - License: MIT

32. Microsoft.AspNetCore.Mvc.Testing / TestHost /
    Microsoft.AspNetCore.Components.Authorization 10.0.16
    - License: MIT (test-only)

=== Notes ===

- No vendor PKCS#11 middleware is bundled, named, or endorsed. Deployers
  provide it; OpenSC is installed as a convenience module option.
- Microsoft SignTool is NOT included (Linux-only worker).
- Bootstrap is NOT present anywhere in the repository (removed); no SBOM
  entry applies.
- Runtime dependencies listed above may have their own transitive
  dependencies not explicitly enumerated here. See individual component
  documentation for complete dependency trees.
- SPDX JSON SBOMs for published images are generated and retained by the
  offline release operator from the authenticated image digests. The
  GitHub Docker Hub notice workflow is not an SBOM or publication authority.
