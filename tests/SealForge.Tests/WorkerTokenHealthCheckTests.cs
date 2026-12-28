using System.Net;
using System.Net.Http.Json;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using SealForge.Application.Dtos;
using SealForge.Web.HealthChecks;
using SealForge.Web.Localization;

namespace SealForge.Tests;

public sealed class WorkerTokenHealthCheckTests
{
    [Fact]
    public async Task CheckHealthAsync_StructuredWorkerPayload_ExposesComponentData()
    {
        var status = HardwareTokenStatusResponse.Unavailable("PKCS#11 module initialization failed.") with
        {
            ModuleConfigured = true,
            ConfigurationComplete = true,
            Pkcs11Module = new Pkcs11ModuleStatus(
                Pkcs11ModuleState.PresentButNotLoadable,
                Pkcs11ModuleFailureCode.InitializationFailed,
                "PKCS#11 module initialization failed."),
            Token = new HardwareTokenDetails(
                HardwareTokenState.NotQueried,
                null,
                null,
                "PKCS#11 module initialization failed."),
            RegisteredTokenId = Guid.NewGuid(),
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "PKCS11_MODULE_MISSING_UNLOADABLE",
                "PKCS#11 module initialization failed.")
        };
        using var client = new HttpClient(new StubHandler(status));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build();
        var check = new WorkerTokenHealthCheck(new StubHttpClientFactory(client), configuration);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Degraded, result.Status);
        var module = Assert.IsType<Dictionary<string, object>>(result.Data["pkcs11Module"]);
        Assert.Equal("PresentButNotLoadable", module["state"]);
        Assert.Equal("InitializationFailed", module["failureCode"]);
        Assert.Equal("PKCS#11 module initialization failed.", module["reason"]);
        var issues = Assert.IsType<List<Dictionary<string, object>>>(result.Data[HealthTextCatalog.DescriptionIssuesKey]);
        Assert.Contains(issues, issue =>
            (string)issue[HealthTextCatalog.IssueCodeKey] == HealthTextCatalog.TokenModuleUnavailable
            && (string?)issue.GetValueOrDefault(HealthTextCatalog.IssueArgumentKey) == "PKCS#11 module initialization failed.");

        var token = Assert.IsType<Dictionary<string, object>>(result.Data["token"]);
        Assert.Equal("NotQueried", token["state"]);
        Assert.Equal("PKCS#11 module initialization failed.", token["reason"]);

        Assert.True((bool)result.Data["configurationComplete"]);
        // No global certificate-selection data is synthesized from token state.
        Assert.DoesNotContain("certificateThumbprintConfigured", result.Data.Keys);
        Assert.DoesNotContain("certificateThumbprintMatches", result.Data.Keys);
        var readiness = Assert.IsType<Dictionary<string, object>>(result.Data["signingReadiness"]);
        Assert.Equal("Blocked", readiness["state"]);
        Assert.Equal("PKCS11_MODULE_MISSING_UNLOADABLE", readiness["reasonCode"]);
    }

    [Fact]
    public async Task CheckHealthAsync_OldWorkerPayload_IsRejectedAsDegraded()
    {
        const string oldWorkerPayload = """
            {
              "status": "Detected",
              "moduleConfigured": true,
              "moduleAvailable": true,
              "configurationComplete": true,
              "tokenDetected": true,
              "tokenLabel": "Test token",
              "tokenSerialNumber": "1234",
              "tokenCertificateThumbprints": [],
              "tokenCertificateThumbprint": null,
              "configuredCertificateThumbprint": "AABB",
              "certificateThumbprintMatches": true,
              "pinSecretFileConfigured": true,
              "pinSecretFileExists": true,
              "pinSecretFileReadable": true,
              "pinSecretFileOwnerOnly": true,
              "pinSecretFileHasContent": true,
              "message": "ok",
              "checkedAtUtc": "2026-08-03T12:00:00+00:00",
              "pinConfigured": true,
              "toolsReady": true,
              "tools": {
                "jsignAvailable": true,
                "verificationAvailable": true
              },
              "timestampReachable": true,
              "timestampUrl": null,
              "signingCertificate": null,
              "lockedInstances": []
            }
            """;
        using var client = new HttpClient(new RawPayloadHandler(oldWorkerPayload));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build();
        var check = new WorkerTokenHealthCheck(new StubHttpClientFactory(client), configuration);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        // A worker payload without the current structured component state is
        // rejected as Degraded — it is never accepted as healthy.
        Assert.Equal(HealthStatus.Degraded, result.Status);
        Assert.Contains("component metadata is unavailable", result.Description, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("pkcs11Module", result.Data.Keys);
        Assert.DoesNotContain("token", result.Data.Keys);
        Assert.DoesNotContain("certificateThumbprintConfigured", result.Data.Keys);
        Assert.DoesNotContain("signingReadiness", result.Data.Keys);
    }

    [Fact]
    public async Task CheckHealthAsync_DetectedTokenWithoutRegistration_IsHealthyAndReportsNotConfigured()
    {
        var status = UiTestData.DetectedToken() with
        {
            RegisteredTokenId = null,
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "TOKEN_NOT_CONFIGURED",
                "No signing token is registered.")
        };
        using var client = new HttpClient(new StubHandler(status));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build();
        var check = new WorkerTokenHealthCheck(new StubHttpClientFactory(client), configuration);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Healthy, result.Status);
        Assert.Contains("not registered", result.Description, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("physical", result.Description, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("NotConfigured", result.Data["tokenStatus"]);
        Assert.False((bool)result.Data["tokenRegistered"]);
        Assert.Equal(
            HealthTextCatalog.TokenNotRegistered,
            result.Data[HealthTextCatalog.DescriptionCodeKey]);
        var readiness = Assert.IsType<Dictionary<string, object>>(result.Data["signingReadiness"]);
        Assert.Equal("Blocked", readiness["state"]);
    }

    [Fact]
    public async Task CheckHealthAsync_NoRegisteredToken_DoesNotAddTimestampIssue()
    {
        var status = HardwareTokenStatusResponse.Unavailable("No signing token is registered.") with
        {
            ToolsReady = true,
            Tools = new ToolsStatus(JsignAvailable: true, VerificationAvailable: true),
            Pkcs11Module = new Pkcs11ModuleStatus(
                Pkcs11ModuleState.NotConfigured,
                null,
                "No signing token is registered."),
            Token = new HardwareTokenDetails(
                HardwareTokenState.NotQueried,
                null,
                null,
                "No signing token is registered."),
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "TOKEN_NOT_CONFIGURED",
                "No signing token is registered."),
            TimestampReachable = false,
            TimestampUrl = null,
            RegisteredTokenId = null
        };
        using var client = new HttpClient(new StubHandler(status));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build();
        var check = new WorkerTokenHealthCheck(new StubHttpClientFactory(client), configuration);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Healthy, result.Status);
        Assert.Contains("not registered", result.Description, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Signing token is not available", result.Description);
        Assert.DoesNotContain("Timestamp authority", result.Description);
    }

    [Fact]
    public async Task CheckHealthAsync_UnregisteredTokenWithUnloadableModule_RemainsDegraded()
    {
        var status = UiTestData.DetectedToken() with
        {
            Status = HardwareTokenStatus.Unavailable,
            ModuleAvailable = false,
            Pkcs11Module = new Pkcs11ModuleStatus(
                Pkcs11ModuleState.PresentButNotLoadable,
                Pkcs11ModuleFailureCode.InitializationFailed,
                "PKCS#11 module initialization failed."),
            Token = new HardwareTokenDetails(
                HardwareTokenState.NotQueried,
                null,
                null,
                "PKCS#11 module initialization failed."),
            RegisteredTokenId = null
        };
        using var client = new HttpClient(new StubHandler(status));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build();
        var check = new WorkerTokenHealthCheck(new StubHttpClientFactory(client), configuration);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Degraded, result.Status);
        Assert.Contains("PKCS#11 module initialization failed.", result.Description);
        Assert.DoesNotContain("No physical signing token is registered", result.Description);
    }

    [Fact]
    public async Task CheckHealthAsync_RegisteredTokenWithPinReentryRequired_IsDegraded()
    {
        var status = UiTestData.DetectedToken() with
        {
            PinConfigured = false,
            PinZeroized = true,
            PinLifecycleReason = "PIN zeroized — re-enter required.",
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "PIN_REQUIRED_REENTRY",
                "PIN zeroized — re-enter it in the token review panel.")
        };
        using var client = new HttpClient(new StubHandler(status));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build();
        var check = new WorkerTokenHealthCheck(new StubHttpClientFactory(client), configuration);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Degraded, result.Status);
        Assert.Contains("PIN", result.Description, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("re-enter", result.Description, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CheckHealthAsync_TokenSlotsSuccess_PopulatesLoadedLibraries()
    {
        var status = UiTestData.DetectedToken();
        var slots = new TokenSlotsResponse(
            Tokens: [],
            LoadedLibraries:
            [
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/opensc-pkcs11.so",
                    Pkcs11LibraryLoadStatus.Loaded,
                    null,
                    null),
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/softhsm2.so",
                    Pkcs11LibraryLoadStatus.Missing,
                    Pkcs11ModuleFailureCode.FileNotFound,
                    "PKCS#11 module not found.")
            ],
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable);
        using var client = new HttpClient(new StatusAndSlotsHandler(status, slots));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build();
        var check = new WorkerTokenHealthCheck(new StubHttpClientFactory(client), configuration);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        // Composite status is unaffected by the informational token-slots data.
        Assert.Equal(HealthStatus.Healthy, result.Status);

        var libraries = Assert.IsType<List<Dictionary<string, object>>>(result.Data["loadedLibraries"]);
        Assert.Equal(2, libraries.Count);

        Assert.Equal("/usr/lib/pkcs11/opensc-pkcs11.so", libraries[0]["path"]);
        Assert.Equal("Loaded", libraries[0]["status"]);
        Assert.Equal(string.Empty, libraries[0]["failureCode"]);
        Assert.Equal(string.Empty, libraries[0]["reason"]);

        Assert.Equal("/usr/lib/pkcs11/softhsm2.so", libraries[1]["path"]);
        Assert.Equal("Missing", libraries[1]["status"]);
        Assert.Equal("FileNotFound", libraries[1]["failureCode"]);
        Assert.Equal("PKCS#11 module not found.", libraries[1]["reason"]);

        Assert.Equal("Reachable", result.Data["pcscDiagnostic"]);
    }

    [Fact]
    public async Task CheckHealthAsync_RegisteredTokenMissingAndZeroReaders_ReportsReaderGuidance()
    {
        var status = UiTestData.DetectedToken() with
        {
            Status = HardwareTokenStatus.NotDetected,
            TokenDetected = false,
            Token = new HardwareTokenDetails(
                HardwareTokenState.NoTokenPresent,
                null,
                null,
                "No PC/SC reader is visible."),
            Message = "Signing token is not available.",
            RegisteredTokenId = Guid.NewGuid(),
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "TOKEN_NOT_DETECTED",
                "No PC/SC reader is visible.")
        };
        var slots = new TokenSlotsResponse(
            Tokens: [],
            LoadedLibraries: [],
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable,
            PcscReaderCount: 0);
        using var client = new HttpClient(new StatusAndSlotsHandler(status, slots));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build();
        var check = new WorkerTokenHealthCheck(new StubHttpClientFactory(client), configuration);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Degraded, result.Status);
        Assert.Contains("No PC/SC reader is visible", result.Description);
        Assert.Contains("USB passthrough", result.Description);
        Assert.Contains("pcscd", result.Description);
        Assert.Equal(0, result.Data["pcscReaderCount"]);
        Assert.Equal("Reachable", result.Data["pcscDiagnostic"]);
    }

    [Fact]
    public async Task CheckHealthAsync_RegisteredTokenMissingWithVisibleReader_KeepsGenericMessage()
    {
        var status = UiTestData.DetectedToken() with
        {
            Status = HardwareTokenStatus.NotDetected,
            TokenDetected = false,
            Token = new HardwareTokenDetails(
                HardwareTokenState.NoTokenPresent,
                null,
                null,
                "No PKCS#11 token is present."),
            Message = "Signing token is not available.",
            RegisteredTokenId = Guid.NewGuid(),
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "TOKEN_NOT_DETECTED",
                "No PKCS#11 token is present.")
        };
        var slots = new TokenSlotsResponse(
            Tokens: [],
            LoadedLibraries: [],
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable,
            PcscReaderCount: 1);
        using var client = new HttpClient(new StatusAndSlotsHandler(status, slots));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build();
        var check = new WorkerTokenHealthCheck(new StubHttpClientFactory(client), configuration);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Degraded, result.Status);
        Assert.Contains("Signing token is not available.", result.Description);
        Assert.DoesNotContain("No PC/SC reader is visible", result.Description);
        Assert.Equal(1, result.Data["pcscReaderCount"]);
    }

    [Fact]
    public async Task CheckHealthAsync_TokenSlotsFailure_OmitsLoadedLibrariesAndKeepsStatus()
    {
        var status = UiTestData.DetectedToken();
        using var client = new HttpClient(
            new StatusAndSlotsHandler(status, slots: null, slotsStatus: HttpStatusCode.ServiceUnavailable));
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build();
        var check = new WorkerTokenHealthCheck(new StubHttpClientFactory(client), configuration);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Healthy, result.Status);
        Assert.DoesNotContain("loadedLibraries", result.Data.Keys);
        Assert.DoesNotContain("pcscDiagnostic", result.Data.Keys);
    }

    private sealed class StubHttpClientFactory : IHttpClientFactory
    {
        private readonly HttpClient _client;

        public StubHttpClientFactory(HttpClient client)
        {
            _client = client;
        }

        public HttpClient CreateClient(string name) => _client;
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly HardwareTokenStatusResponse _status;

        public StubHandler(HardwareTokenStatusResponse status)
        {
            _status = status;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            // Token-slots is informational — old workers do not serve it.
            if (request.RequestUri?.AbsolutePath == "/api/v1/token-slots")
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            }

            Assert.Equal("/api/v1/token-status", request.RequestUri?.AbsolutePath);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(_status)
            });
        }
    }

    private sealed class RawPayloadHandler : HttpMessageHandler
    {
        private readonly string _payload;

        public RawPayloadHandler(string payload)
        {
            _payload = payload;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            // Token-slots is informational — old workers do not serve it.
            if (request.RequestUri?.AbsolutePath == "/api/v1/token-slots")
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            }

            Assert.Equal("/api/v1/token-status", request.RequestUri?.AbsolutePath);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(_payload, Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class StatusAndSlotsHandler : HttpMessageHandler
    {
        private readonly HardwareTokenStatusResponse _status;
        private readonly TokenSlotsResponse? _slots;
        private readonly HttpStatusCode _slotsStatus;

        public StatusAndSlotsHandler(
            HardwareTokenStatusResponse status,
            TokenSlotsResponse? slots,
            HttpStatusCode slotsStatus = HttpStatusCode.OK)
        {
            _status = status;
            _slots = slots;
            _slotsStatus = slotsStatus;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            if (request.RequestUri?.AbsolutePath == "/api/v1/token-slots")
            {
                if (_slots is null)
                {
                    return Task.FromResult(new HttpResponseMessage(_slotsStatus));
                }

                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(_slots)
                });
            }

            Assert.Equal("/api/v1/token-status", request.RequestUri?.AbsolutePath);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(_status)
            });
        }
    }
}
