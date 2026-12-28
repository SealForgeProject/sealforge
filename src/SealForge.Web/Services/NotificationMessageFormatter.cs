using System.Globalization;
using Microsoft.Extensions.Localization;
using SealForge.Domain.Enums;
using SealForge.Web.Localization;

namespace SealForge.Web.Services;

/// <summary>
/// Formats stored English notification prefixes in the current UI language and
/// exposes the same mapping to search so displayed text and search agree.
/// </summary>
public sealed class NotificationMessageFormatter(IStringLocalizer<SharedResource> localizer)
{
    private static readonly (SigningJobStatus Status, string Key)[] Prefixes =
    [
        (SigningJobStatus.ReadyForDownload, "Notifications.Message.SigningCompleted"),
        (SigningJobStatus.Failed, "Notifications.Message.SigningFailed"),
        (SigningJobStatus.Cancelled, "Notifications.Message.SigningCancelled"),
        (SigningJobStatus.Rejected, "Notifications.Message.SigningRejected"),
        (SigningJobStatus.BlockedByTokenState, "Jobs.Status.BlockedByTokenState"),
        (SigningJobStatus.Expired, "Notifications.Message.SigningExpired"),
        (SigningJobStatus.AwaitingPin, "Notifications.Message.AwaitingPin"),
        (SigningJobStatus.PendingApproval, "Notifications.Message.PendingApproval")
    ];

    public string Format(string message, SigningJobStatus? status)
    {
        var key = KeyFor(status);
        if (key is null)
            return localizer.LocalizeServiceMessage(message) ?? message;

        var separator = message.IndexOf(": ", StringComparison.Ordinal);
        var detail = separator >= 0 ? message[(separator + 2)..] : message;
        return $"{localizer[key]}: {detail}";
    }

    public IReadOnlyList<SigningJobStatus> StatusesMatching(string searchText) =>
        string.IsNullOrWhiteSpace(searchText)
            ? []
            : Prefixes
                .Where(prefix => Contains(localizer[prefix.Key].Value, searchText))
                .Select(prefix => prefix.Status)
                .ToArray();

    /// <summary>
    /// Matches a search against the localized prefix on its own or against the
    /// displayed "prefix: filename" form, returning the filename part.
    /// </summary>
    public IReadOnlyList<NotificationSearchMatch> MatchSearch(string searchText)
    {
        if (string.IsNullOrWhiteSpace(searchText))
            return [];

        var matches = new List<NotificationSearchMatch>();
        foreach (var prefix in Prefixes)
        {
            var localized = localizer[prefix.Key].Value;
            if (Contains(localized, searchText))
            {
                matches.Add(new(prefix.Status, null));
                continue;
            }

            var separator = searchText.IndexOf(':');
            if (separator > 0)
            {
                var prefixPart = searchText[..separator].Trim();
                var detail = searchText[(separator + 1)..].TrimStart(' ', '	');
                if (prefixPart.Length > 0 && EndsWith(localized, prefixPart))
                {
                    // A suffix of the prefix plus ": filename" matches its
                    // displayed form; the detail keeps the filename verbatim.
                    matches.Add(new(prefix.Status, detail.Length > 0 ? detail : null));
                    continue;
                }
            }

        }
        return matches;
    }

    private static bool Contains(string text, string search) =>
        text.Contains(search, StringComparison.OrdinalIgnoreCase) ||
        CultureInfo.CurrentUICulture.CompareInfo.IndexOf(
            text, search, CompareOptions.IgnoreCase) >= 0;

    private static bool EndsWith(string text, string suffix) =>
        text.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) ||
        CultureInfo.CurrentUICulture.CompareInfo.IsSuffix(
            text, suffix, CompareOptions.IgnoreCase);

    private static string? KeyFor(SigningJobStatus? status) =>
        Prefixes.FirstOrDefault(prefix => prefix.Status == status).Key;
}

public sealed record NotificationSearchMatch(SigningJobStatus Status, string? Detail);
