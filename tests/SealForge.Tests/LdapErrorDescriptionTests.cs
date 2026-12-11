using System.DirectoryServices.Protocols;
using System.Net.Sockets;
using SealForge.Infrastructure.Ldap;

namespace SealForge.Tests;

/// <summary>
/// The realm connection test is only useful if it names the actual cause. These
/// cases pin the wording an administrator relies on to fix the configuration.
/// </summary>
public sealed class LdapErrorDescriptionTests
{
    [Fact]
    public void AnonymousSearchRefused_ExplainsThatAServiceBindIsNeeded()
    {
        var exception = new LdapException(50, "Insufficient access", string.Empty);

        var message = LdapError.Describe(exception);

        Assert.Contains("LDAP result 50", message, StringComparison.Ordinal);
        Assert.Contains("anonymous search", message, StringComparison.Ordinal);
    }

    [Fact]
    public void DirectoryOperationException_KeepsTheHintWithoutTheWrapperPrefix()
    {
        // The search path throws this instead of LdapException; the administrator
        // must see the same diagnosis, not the framework's wrapper sentence.
        var exception = new DirectoryOperationException(
            "An operation error occurred. 000004DC: LdapErr: DSID-0C090D5C, comment: In order " +
            "to perform this operation a successful bind must be completed on the connection.");

        var message = LdapError.Describe(exception);

        Assert.StartsWith("LDAP result", message, StringComparison.Ordinal);
        Assert.Contains("refuses anonymous requests", message, StringComparison.Ordinal);
        Assert.DoesNotContain("An operation error occurred.", message, StringComparison.Ordinal);
    }

    [Fact]
    public void ActiveDirectoryAnonymousOperationRefused_NamesTheCause()
    {
        // Verbatim reply from an Active Directory domain controller to the
        // anonymous base search the connection test performs.
        var exception = new LdapException(
            1,
            "Operations error",
            "000004DC: LdapErr: DSID-0C090D5C, comment: In order to perform this operation a " +
            "successful bind must be completed on the connection., data 0, v4563");

        var message = LdapError.Describe(exception);

        Assert.Contains("LDAP result 1", message, StringComparison.Ordinal);
        Assert.Contains("refuses anonymous requests", message, StringComparison.Ordinal);
        Assert.Contains("bind identity and bind secret", message, StringComparison.Ordinal);
    }

    [Fact]
    public void ActiveDirectoryWrongPassword_NamesTheSubCode()
    {
        var exception = new LdapException(
            49,
            "Invalid credentials",
            "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v2580");

        var message = LdapError.Describe(exception);

        Assert.Contains("LDAP result 49", message, StringComparison.Ordinal);
        Assert.Contains("the password is wrong (data 52e)", message, StringComparison.Ordinal);
        Assert.Contains("Server said: 80090308", message, StringComparison.Ordinal);
    }

    [Fact]
    public void ActiveDirectoryLockedOut_NamesTheSubCode()
    {
        var exception = new LdapException(
            49,
            "Invalid credentials",
            "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 775, v2580");

        var message = LdapError.Describe(exception);

        Assert.Contains("locked out (data 775)", message, StringComparison.Ordinal);
    }

    [Fact]
    public void SimpleBindRefusedOn389_ExplainsStrongAuthentication()
    {
        var exception = new LdapException(8, "Strong auth required", string.Empty);

        var message = LdapError.Describe(exception);

        Assert.Contains("secure connection", message, StringComparison.Ordinal);
        Assert.Contains("389", message, StringComparison.Ordinal);
    }

    [Fact]
    public void WrongBaseDn_SaysTheBaseDoesNotExist()
    {
        var exception = new LdapException(32, "No such object", string.Empty);

        var message = LdapError.Describe(exception);

        Assert.Contains("base DN does not exist", message, StringComparison.Ordinal);
    }

    [Fact]
    public void ServerBusy_NamesTheBusyResult()
    {
        var exception = new LdapException(51, "Busy", string.Empty);

        var message = LdapError.Describe(exception);

        Assert.Contains("LDAP result 51", message, StringComparison.Ordinal);
        Assert.Contains("server is busy", message, StringComparison.Ordinal);
    }

    [Fact]
    public void ServerDown_NamesTheLostConnection()
    {
        var exception = new LdapException(81, "Server down", string.Empty);

        var message = LdapError.Describe(exception);

        Assert.Contains("LDAP result 81", message, StringComparison.Ordinal);
        Assert.Contains("lost the directory connection", message, StringComparison.Ordinal);
        Assert.DoesNotContain("busy", message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(51)]
    [InlineData(52)]
    [InlineData(81)]
    [InlineData(85)]
    [InlineData(91)]
    public void TransientDirectoryFailures_AreRetryable(int errorCode)
    {
        Assert.True(LdapError.IsTransient(
            new LdapException(errorCode, "transient", string.Empty)));
    }

    [Fact]
    public void UnknownResultCode_StillReportsTheCodeAndDiagnostic()
    {
        var exception = new LdapException(1234, "Odd", "server diagnostic line");

        var message = LdapError.Describe(exception);

        Assert.Contains("LDAP result 1234", message, StringComparison.Ordinal);
        Assert.Contains("Server said: server diagnostic line", message, StringComparison.Ordinal);
    }

    [Fact]
    public void MultipathDiagnostic_IsCollapsedToASingleLine()
    {
        var exception = new LdapException(49, "Invalid", "line one\r\nline two\nline three");

        var message = LdapError.Describe(exception);

        Assert.DoesNotContain('\n', message);
        Assert.Contains("line one line two line three", message, StringComparison.Ordinal);
    }

    [Fact]
    public void LongDiagnostic_IsTruncated()
    {
        var exception = new LdapException(49, "Invalid", new string('x', 1000));

        var message = LdapError.Describe(exception);

        Assert.Contains('…', message);
        Assert.True(message.Length < 500, $"message was {message.Length} characters");
    }

    [Fact]
    public void RefusedConnection_KeepsTheSocketReason()
    {
        var exception = new SocketException((int)SocketError.ConnectionRefused);

        var message = LdapError.Describe(exception);

        Assert.Contains("TCP connection failed", message, StringComparison.Ordinal);
    }
}
