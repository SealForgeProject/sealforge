using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Builder;

namespace SealForge.Web.Auth;

/// <summary>
/// API scope enum — single source of truth for all scope definitions.
/// Append new values here; they automatically appear in the UI.
/// </summary>
public enum ApiScope
{
    [Display(Name = "submit")] Submit,
    [Display(Name = "status")] Status,
    [Display(Name = "download")] Download,
    [Display(Name = "health:read")] HealthRead
}

/// <summary>
/// Extension methods for <see cref="ApiScope"/>.
/// </summary>
public static class ApiScopeExtensions
{
    /// <summary>
    /// Returns the scope string value from the <see cref="DisplayAttribute.Name"/>.
    /// </summary>
    public static string GetName(this ApiScope scope)
    {
        var field = typeof(ApiScope).GetField(scope.ToString());
        var display = field?.GetCustomAttributes(typeof(DisplayAttribute), false)
            .Cast<DisplayAttribute>()
            .FirstOrDefault();
        return display?.Name ?? scope.ToString().ToLowerInvariant();
    }

    /// <summary>
    /// Returns a human-readable label for the scope (used in UI dropdowns).
    /// </summary>
    public static string GetLabel(this ApiScope scope) => scope switch
    {
        ApiScope.Submit => "Submit signing jobs",
        ApiScope.Status => "Check job status",
        ApiScope.Download => "Download artifacts",
        ApiScope.HealthRead => "Read health details",
        _ => scope.GetName()
    };
}

/// <summary>
/// Endpoint metadata declaring the API scope required for the endpoint.
/// </summary>
public sealed record ApiScopeMetadata(string Scope);

/// <summary>
/// Endpoint convention helpers for declaring API scope requirements.
/// </summary>
public static class ApiScopeEndpointConventionExtensions
{
    public static TBuilder RequireApiScope<TBuilder>(this TBuilder builder, string scope)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scope);
        builder.WithMetadata(new ApiScopeMetadata(scope));
        return builder;
    }

    public static TBuilder RequireApiScope<TBuilder>(this TBuilder builder, ApiScope scope)
        where TBuilder : IEndpointConventionBuilder
    {
        return builder.RequireApiScope(scope.GetName());
    }
}
