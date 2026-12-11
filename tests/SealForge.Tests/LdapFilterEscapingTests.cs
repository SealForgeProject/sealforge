using SealForge.Infrastructure.Ldap;

namespace SealForge.Tests;

/// <summary>
/// RFC 4515 escaping for the username substituted into an LDAP search filter.
/// </summary>
public sealed class LdapFilterEscapingTests
{
    [Theory]
    [InlineData("plain.user", "plain.user")]
    [InlineData(@"corp\user", @"corp\5cuser")]
    [InlineData("wild*card", @"wild\2acard")]
    [InlineData("paren(thesis)", @"paren\28thesis\29")]
    [InlineData("nul\0byte", @"nul\00byte")]
    [InlineData("*)(uid=*", @"\2a\29\28uid=\2a")]
    public void EscapeFilterValue_EscapesRfc4515SpecialCharacters(
        string value,
        string expected)
    {
        Assert.Equal(expected, LdapAuthenticator.EscapeFilterValue(value));
    }

    [Theory]
    [InlineData(null, "new-object", true)]
    [InlineData("", "new-object", true)]
    [InlineData("same-object", "same-object", true)]
    [InlineData("SAME-OBJECT", "same-object", true)]
    [InlineData("old-object", "new-object", false)]
    [InlineData("old-object", null, false)]
    public void DirectoryIdentityMatches_BindsToImmutableDirectoryId(
        string? stored,
        string? resolved,
        bool expected)
    {
        Assert.Equal(
            expected,
            LdapAuthenticator.DirectoryIdentityMatches(stored, resolved));
    }
}
