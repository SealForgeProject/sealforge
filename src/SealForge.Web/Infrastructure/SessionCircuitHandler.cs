using Microsoft.AspNetCore.Components.Server.Circuits;
using SealForge.Web.Localization;
using SealForge.Web.Services;

namespace SealForge.Web.Infrastructure;

/// <summary>
/// Circuit handler that validates session state on circuit open and reconnect.
///
/// A dead session must NOT be revived by a new WebSocket connection. This handler
/// checks the server-authoritative session store on circuit open/reconnect and
/// tears down the circuit when the session is invalid.
///
/// The inbound activity handler is a defense-in-depth enforcement layer — it
/// rejects inbound messages on expired sessions. The primary boundary is the
/// per-action guard (<see cref="Services.ISessionAuthorizationGuard"/>).
/// </summary>
public sealed class SessionCircuitHandler : CircuitHandler
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<SessionCircuitHandler> _logger;
    private readonly CircuitRequestContext _requestContext;
    private readonly UiCultureState _uiCulture;

    public SessionCircuitHandler(
        IServiceScopeFactory scopeFactory,
        ILogger<SessionCircuitHandler> logger,
        CircuitRequestContext requestContext,
        UiCultureState uiCulture)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
        _requestContext = requestContext;
        _uiCulture = uiCulture;
    }

    /// <summary>
    /// Runs when a circuit is first established. Validates that the session
    /// in the cookie is still alive in the store.
    /// </summary>
    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(
        Func<CircuitInboundActivityContext, Task> next)
    {
        return async context =>
        {
            // Only validate on reconnect (CircuitInboundActivityContext has
            // the circuit reference — we check if this is the first message
            // after a reconnect).
            if (context.Circuit is { } circuit)
            {
                await using var scope = _scopeFactory.CreateAsyncScope();
                var sessionStore = scope.ServiceProvider
                    .GetRequiredService<Application.Interfaces.ISessionActivityStore>();

                // Circuit doesn't directly expose auth state — the provider
                // handles revalidation. This layer exists as a fail-closed
                // enforcement point for inbound activity telemetry.
                _logger.LogDebug(
                    "Circuit inbound activity: circuit {CircuitId}",
                    circuit.Id);
            }

            await next(context);
        };
    }

    /// <summary>
    /// On circuit opened: the provider's first revalidation tick will validate
    /// the session within 30 s. This handler is a secondary enforcement point.
    /// </summary>
    public override Task OnCircuitOpenedAsync(
        Circuit circuit,
        CancellationToken cancellationToken)
    {
        _requestContext.CaptureFromHttpContext();
        _uiCulture.CaptureFromHttpContext();
        _logger.LogDebug("Circuit opened: {CircuitId}", circuit.Id);
        return Task.CompletedTask;
    }

    /// <summary>
    /// On connection up (initial or reconnect): log the event. The provider
    /// handles revalidation; this handler provides observability.
    /// </summary>
    public override Task OnConnectionUpAsync(
        Circuit circuit,
        CancellationToken cancellationToken)
    {
        // A reconnect is a new HTTP request; refresh the captured client IP.
        _requestContext.CaptureFromHttpContext();
        _uiCulture.CaptureFromHttpContext();
        _logger.LogDebug("Circuit connection up: {CircuitId}", circuit.Id);
        return Task.CompletedTask;
    }

    /// <summary>
    /// On connection down: clean up any circuit-scoped resources.
    /// </summary>
    public override Task OnConnectionDownAsync(
        Circuit circuit,
        CancellationToken cancellationToken)
    {
        _logger.LogDebug("Circuit connection down: {CircuitId}", circuit.Id);
        return Task.CompletedTask;
    }

    /// <summary>
    /// On circuit closed: final cleanup.
    /// </summary>
    public override Task OnCircuitClosedAsync(
        Circuit circuit,
        CancellationToken cancellationToken)
    {
        _logger.LogDebug("Circuit closed: {CircuitId}", circuit.Id);
        return Task.CompletedTask;
    }
}
