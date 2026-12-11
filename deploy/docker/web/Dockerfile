# SealForge Web Dockerfile
# Build and runtime for the ASP.NET Core web application (REST API + Admin UI)

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Copy project files and restore
COPY src/SealForge.Domain/SealForge.Domain.csproj src/SealForge.Domain/
COPY src/SealForge.Application/SealForge.Application.csproj src/SealForge.Application/
COPY src/SealForge.Infrastructure/SealForge.Infrastructure.csproj src/SealForge.Infrastructure/
COPY src/SealForge.Web/SealForge.Web.csproj src/SealForge.Web/
RUN dotnet restore src/SealForge.Web/SealForge.Web.csproj

# Copy source and build
COPY . .
# Publish runs its own restore against the layer cache. Disable the online
# NuGet audit/signature checks so an offline host can still build, then fail
# the image if the Blazor framework asset is absent.
# Release bundle files are 0640 root:root; make the publish output readable by
# the non-root runtime without making it writable or executable.
RUN DOTNET_NUGET_SIGNATURE_VERIFICATION=false dotnet publish src/SealForge.Web/SealForge.Web.csproj \
        -c Release -o /app/publish \
        -p:NuGetAudit=false -p:RestoreIgnoreFailedSources=true \
    && test -f /app/publish/wwwroot/_framework/blazor.web.js \
    && chmod -R a+rX,go-w /app/publish

# Runtime image
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime

# ── Explicit non-root UID contract (SEC-REVIEW P0-1) ─────────
# Declare APP_UID ourselves instead of relying on the base image's ENV, so a
# base-image change cannot silently flip the web process back to root.
ARG SEALFORGE_APP_UID=1654
ENV APP_UID=${SEALFORGE_APP_UID}

# LDAP authentication P/Invokes the platform OpenLDAP client. .NET 10 runtime
# images are Ubuntu 24.04, where libldap2 provides libldap.so.2.
# libgssapi-krb5-2 supplies libgssapi_krb5.so.2: System.DirectoryServices.Protocols
# probes it for SASL/GSSAPI and logs a load failure to stderr when it is absent,
# even for the Basic/Anonymous binds SealForge uses today.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libldap2 libsasl2-2 libgssapi-krb5-2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /app/publish .

# Create shared artifacts directory (writable by non-root user)
RUN mkdir -p /var/lib/sealforge/artifacts && chown $APP_UID:$APP_UID /var/lib/sealforge/artifacts

# Create DataProtection keys directory (persisted via named volume)
RUN mkdir -p /var/lib/sealforge/dataprotection-keys && chown $APP_UID:$APP_UID /var/lib/sealforge/dataprotection-keys

# Legal files: SealForge license/notices + third-party notices
RUN mkdir -p /usr/share/doc/sealforge
COPY LICENSE /usr/share/doc/sealforge/LICENSE
COPY NOTICE /usr/share/doc/sealforge/NOTICE
COPY THIRD_PARTY_NOTICES.md /usr/share/doc/sealforge/THIRD_PARTY_NOTICES.md

# Run as non-root user
USER $APP_UID

EXPOSE 8080

ENTRYPOINT ["dotnet", "SealForge.Web.dll"]
