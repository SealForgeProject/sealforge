# SealForge Worker Dockerfile
# Build and runtime for the Jsign-based signing worker.
# Bundles Jsign with version pinning.
# Does NOT bundle any vendor PKCS#11 middleware — deployers mount theirs.
#
# Hardening (SEC-REVIEW):
#   - Explicit APP_UID contract (ARG + ENV), independent of the base image.
#   - Runtime image runs as USER $APP_UID (non-root, default 1654) — the
#     trust-CA import that needs root moved to import-trust.sh, executed by
#     the dedicated init container (see docker-compose.yml).
#   - The worker entrypoint is a plain `dotnet` launch; no root anywhere.

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Copy project files and restore
COPY src/SealForge.Domain/SealForge.Domain.csproj src/SealForge.Domain/
COPY src/SealForge.Application/SealForge.Application.csproj src/SealForge.Application/
COPY src/SealForge.Infrastructure/SealForge.Infrastructure.csproj src/SealForge.Infrastructure/
COPY src/SealForge.Worker.Jsign/SealForge.Worker.Jsign.csproj src/SealForge.Worker.Jsign/
RUN dotnet restore src/SealForge.Worker.Jsign/SealForge.Worker.Jsign.csproj

# Copy source and build
COPY . .
# Release bundle files are 0640 root:root; make the publish output readable by
# the non-root runtime without making it writable or executable.
RUN dotnet publish src/SealForge.Worker.Jsign/SealForge.Worker.Jsign.csproj -c Release -o /app/publish --no-restore \
    && chmod -R a+rX,go-w /app/publish

# Runtime image. The SDK is required for `dotnet nuget verify --all`.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS runtime

# ── Explicit non-root UID contract (SEC-REVIEW P0-1) ─────────
# The base image happens to ship APP_UID=1654 today; declare it ourselves so
# a base-image change cannot silently flip the worker back to root.
ARG SEALFORGE_APP_UID=1654
ENV APP_UID=${SEALFORGE_APP_UID}

# Install runtime dependencies for Jsign, Authenticode verification, and
# PKCS#11 token diagnostics. pcscd only recommends libccid; because this image
# uses --no-install-recommends, install libccid explicitly for compatible CCID
# reader support in the dedicated pcscd sidecar.
ARG OSSLSIGNCODE_VERSION=2.8-2
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-17-jre-headless \
    curl \
    ca-certificates \
    osslsigncode="${OSSLSIGNCODE_VERSION}" \
    opensc \
    opensc-pkcs11 \
    libccid \
    pcscd \
    && rm -rf /var/lib/apt/lists/*

# Pin the SDK's built-in code-signing and timestamp root stores to a stable
# path. The SDK directory name changes with every patch release, and the CA
# init container must not guess it at runtime. The SDK signer and timestamp
# root sets stay separate; operator anchors are added to both by the importer.
RUN set -eux; \
    sdk_dir="$(ls -d /usr/share/dotnet/sdk/*/ | sort -V | tail -n 1)"; \
    test -s "${sdk_dir}trustedroots/codesignctl.pem"; \
    test -s "${sdk_dir}trustedroots/timestampctl.pem"; \
    install -d -m 0755 /usr/local/share/sealforge/trust /etc/pki/ca-trust/extracted/pem; \
    install -m 0644 "${sdk_dir}trustedroots/codesignctl.pem" /usr/local/share/sealforge/trust/codesignctl.pem; \
    install -m 0644 "${sdk_dir}trustedroots/timestampctl.pem" /usr/local/share/sealforge/trust/timestampctl.pem

# pcsc-lite 2.5.5 is the pinned PC/SC runtime used by the hotplug sidecar.
# The helper restarts the sidecar directly so pcscd re-enumerates USB readers
# during startup; this does not depend on signal-based reader handling. The
# source archive is pinned by SHA-256 and installed before OpenSC so OpenSC
# links its PC/SC backend to this version rather than the distribution library.
ARG PCSC_LITE_VERSION=2.5.5
ARG PCSC_LITE_SHA256=c204c6e15ec4fbf2b65068cc854956d2a40d6f0ee1fda45ed2576d3020304945
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    flex \
    libtool \
    libudev-dev \
    meson \
    ninja-build \
    pkg-config \
    && curl -fsSL -o /tmp/pcsc-lite.tar.gz \
        "https://github.com/LudovicRousseau/PCSC/archive/refs/tags/${PCSC_LITE_VERSION}.tar.gz" \
    && echo "${PCSC_LITE_SHA256}  /tmp/pcsc-lite.tar.gz" | sha256sum -c - \
    && tar xzf /tmp/pcsc-lite.tar.gz -C /tmp \
    && meson setup /tmp/pcsc-lite-build /tmp/PCSC-${PCSC_LITE_VERSION} \
        --prefix=/usr/local \
        --libdir=lib \
        --sbindir=sbin \
        -Ddefault_library=shared \
        -Dlibsystemd=false \
        -Dlibudev=true \
        -Dlibusb=false \
        -Dpolkit=false \
        -Dserial=false \
        -Dsystemdunit=system \
        -Dusb=true \
    && meson compile -C /tmp/pcsc-lite-build \
    && meson install -C /tmp/pcsc-lite-build \
    && ldconfig \
    && ln -sf /usr/local/sbin/pcscd /usr/sbin/pcscd \
    && rm -rf /tmp/pcsc-lite.tar.gz /tmp/PCSC-${PCSC_LITE_VERSION} /tmp/pcsc-lite-build \
    && apt-get purge -y build-essential flex libtool libudev-dev meson ninja-build pkg-config \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

# The PATH and loader order prevent apt pcscd/libpcsclite artifacts from
# silently becoming the runtime implementation after a base-image change.
ENV PATH="/usr/local/sbin:/usr/local/bin:${PATH}"
ENV LD_LIBRARY_PATH=/usr/local/lib
RUN printf '%s\n' /usr/local/lib > /etc/ld.so.conf.d/00-sealforge-pcsc.conf \
    && ldconfig \
    && pcscd --version 2>&1 | grep -F "pcsc-lite version ${PCSC_LITE_VERSION}"

# OpenSC 0.27.0-rc1 (source build) — SafeNet eToken 5110 JC / IDPrime 940 ATR
# recognition. noble's opensc 0.25.0~rc1 reports "token not recognized" for
# those tokens. The resolute .deb cannot be used on noble (requires
# libssl3t64 >= 3.4 vs noble's OpenSSL 3.0), so build the release tarball
# against noble's stable runtime deps (verified Aug 2026). Installed into
# the multiarch libdir so the default OpenSC module path stays valid. The
# Ubuntu package stays installed for its documentation/copyright files.
ARG OPENSC_VERSION=0.27.0-rc1
ARG OPENSC_SHA256=d94ff4f36696f4b474f0a055269d7a98ae0208af17c1481d8e3becd67ea5c2a7
ARG TARGETARCH=amd64
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    flex \
    libtool \
    pkg-config \
    libpcsclite-dev \
    libssl-dev \
    && case "${TARGETARCH}" in \
         arm64) OPENSC_TRIPLET=aarch64-linux-gnu ;; \
         *) OPENSC_TRIPLET=x86_64-linux-gnu ;; \
       esac \
    && export PKG_CONFIG_PATH="/usr/local/lib/pkgconfig:/usr/local/share/pkgconfig:${PKG_CONFIG_PATH:-}" \
    && curl -fsSL -o /tmp/opensc.tar.gz \
        "https://github.com/OpenSC/OpenSC/releases/download/${OPENSC_VERSION}/opensc-${OPENSC_VERSION}.tar.gz" \
    && echo "${OPENSC_SHA256}  /tmp/opensc.tar.gz" | sha256sum -c - \
    && tar xzf /tmp/opensc.tar.gz -C /tmp \
    && cd /tmp/opensc-* \
    && ./configure --prefix=/usr --libdir="/usr/lib/${OPENSC_TRIPLET}" \
        --enable-pkcs11 --disable-zlib --disable-readline \
        --disable-doc --disable-man \
    && make -j"$(nproc)" \
    && make install \
    && cd / && rm -rf /tmp/opensc-* \
    && apt-get purge -y build-essential flex libtool pkg-config libpcsclite-dev libssl-dev \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

# Jsign version pinning — see https://github.com/ebourg/jsign/releases
ARG JSIGN_VERSION=7.5
ARG JSIGN_SHA256=602a51c3545a6dc4fb99bd2ea7152b26d1345916d0c93ddfbd5936cb735af91c

RUN curl -fsSL -o /usr/local/bin/jsign.jar \
    "https://github.com/ebourg/jsign/releases/download/${JSIGN_VERSION}/jsign-${JSIGN_VERSION}.jar" \
    && echo "${JSIGN_SHA256}  /usr/local/bin/jsign.jar" | sha256sum -c - \
    && chmod 755 /usr/local/bin/jsign.jar

# Create Jsign wrapper script
RUN printf '#!/bin/sh\nexec java -jar /usr/local/bin/jsign.jar "$@"\n' > /usr/local/bin/jsign \
    && chmod +x /usr/local/bin/jsign

# Legal files: SealForge license/notices + upstream Jsign license text.
# Third-party component licenses are documented in THIRD_PARTY_NOTICES.md;
# OS package licenses ship with the distribution under /usr/share/doc/<pkg>/.
RUN mkdir -p /usr/share/doc/sealforge/jsign
COPY LICENSE /usr/share/doc/sealforge/LICENSE
COPY NOTICE /usr/share/doc/sealforge/NOTICE
COPY THIRD_PARTY_NOTICES.md /usr/share/doc/sealforge/THIRD_PARTY_NOTICES.md
COPY deploy/docker/worker/jsign-LICENSE.txt /usr/share/doc/sealforge/jsign/LICENSE.txt

# Trust-CA import script — runs as root ONLY in the dedicated init container
# (compose overrides user + command); the worker itself never runs it.
COPY deploy/docker/worker/import-trust.sh /usr/local/bin/sealforge-import-trust.sh
RUN chmod +x /usr/local/bin/sealforge-import-trust.sh

# One-shot secret bootstrap script — runs as root ONLY in the dedicated
# sealforge-secret-init container; provisions the shared app-secrets volume
# (internal API secret) and the Web-only web-secrets volume (SecretProtector
# key) before Web/worker start.
COPY deploy/docker/worker/sealforge-bootstrap-secrets.sh /usr/local/bin/sealforge-bootstrap-secrets.sh
RUN chmod +x /usr/local/bin/sealforge-bootstrap-secrets.sh

# Create worker-owned writable directories for artifacts, the encrypted PIN
# blob, the zeroization-marker volume, and the worker-private processing copy. The compose named volumes
# inherit this UID/GID on first mount.
RUN mkdir -p /var/lib/sealforge/artifacts /var/lib/sealforge/pin /var/lib/sealforge/pin-state /var/lib/sealforge/processing /var/cache/jsign \
    && chown $APP_UID:$APP_UID /var/lib/sealforge/artifacts /var/lib/sealforge/pin /var/lib/sealforge/pin-state /var/lib/sealforge/processing /var/cache/jsign

WORKDIR /app
COPY --from=build /app/publish .

# Port 8081 is the internal worker status API; compose exposes it only on the
# private SealForge network and does not publish it to the host.
EXPOSE 8081

# Non-root worker process (SEC-REVIEW P2-1): root is never started by this image.
USER $APP_UID
ENTRYPOINT ["dotnet", "SealForge.Worker.Jsign.dll"]
