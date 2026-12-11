namespace SealForge.Tests;

public class ReleaseBuilderContractTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "src", "SealForge.Web")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root");
    }

    private static void MakeExecutable(string path)
    {
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("The release-builder fixture requires Linux executable modes.");

        File.SetUnixFileMode(
            path,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
    }

    private static void RunGit(string workingDirectory, params string[] arguments)
    {
        using var process = new System.Diagnostics.Process();
        process.StartInfo = new System.Diagnostics.ProcessStartInfo
        {
            FileName = "/usr/bin/git",
            WorkingDirectory = workingDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var argument in arguments)
            process.StartInfo.ArgumentList.Add(argument);

        Assert.True(process.Start(), "Fixture git process must start");
        var standardOutput = process.StandardOutput.ReadToEnd();
        var standardError = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(
            process.ExitCode == 0,
            $"git {string.Join(' ', arguments)} failed:\n{standardOutput}\n{standardError}");
    }

    [Fact]
    public void ReleaseBuilder_SignedModeRejectsCheckedInManifestDriftBeforeSigning()
    {
        var sourceRoot = FindRepoRoot();
        var fixtureRoot = Path.Combine(Path.GetTempPath(), $"sealforge-release-fixture-{Guid.NewGuid():N}");
        var fakeBin = Path.Combine(Path.GetTempPath(), $"sealforge-release-tools-{Guid.NewGuid():N}");
        var markerPath = Path.Combine(Path.GetTempPath(), $"sealforge-minisign-called-{Guid.NewGuid():N}");
        const string version = "v9.9.9";
        const string fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";

        try
        {
            var ciDirectory = Path.Combine(fixtureRoot, "tests", "ci");
            Directory.CreateDirectory(ciDirectory);
            Directory.CreateDirectory(Path.Combine(fixtureRoot, "deploy", "scripts"));
            Directory.CreateDirectory(fakeBin);

            var builderPath = Path.Combine(ciDirectory, "build-release.sh");
            File.Copy(Path.Combine(sourceRoot, "tests", "ci", "build-release.sh"), builderPath);
            File.Copy(Path.Combine(sourceRoot, "deploy", "scripts", "version-grammar.sh"),
                      Path.Combine(fixtureRoot, "deploy", "scripts", "version-grammar.sh"));
            Directory.CreateDirectory(Path.Combine(fixtureRoot, "scripts"));
            File.Copy(Path.Combine(sourceRoot, "scripts", "bootstrap.sh"), Path.Combine(fixtureRoot, "scripts", "bootstrap.sh"));
            File.WriteAllText(
                Path.Combine(fixtureRoot, "install-manifest.sha256"),
                "# deliberately wrong checked-in manifest\n");
            MakeExecutable(builderPath);

            RunGit(fixtureRoot, "init");
            RunGit(fixtureRoot, "config", "user.name", "SealForge fixture");
            RunGit(fixtureRoot, "config", "user.email", "fixture@example.invalid");
            RunGit(
                fixtureRoot,
                "add",
                "tests/ci/build-release.sh",
                "deploy/scripts/version-grammar.sh",
                "scripts/bootstrap.sh",
                "install-manifest.sha256");
            RunGit(fixtureRoot, "commit", "-m", "fixture release tree");
            RunGit(fixtureRoot, "tag", "-a", version, "-m", "fixture release tag");

            var fakeGitScript = """
                #!/usr/bin/env bash
                set -Eeuo pipefail
                if [[ "${1:-}" == verify-tag ]]; then
                    printf '%s\n' '[GNUPG:] VALIDSIG __FINGERPRINT__ 1 10 00 0 0 0 0 0 0 0'
                    exit 0
                fi
                exec /usr/bin/git "$@"
                """.Replace("__FINGERPRINT__", fingerprint, StringComparison.Ordinal);
            File.WriteAllText(Path.Combine(fakeBin, "git"), fakeGitScript);
            File.WriteAllText(
                Path.Combine(fakeBin, "minisign"),
                """
                #!/usr/bin/env bash
                set -Eeuo pipefail
                : > "${MINISIGN_MARKER:?}"
                exit 99
                """);
            File.WriteAllText(Path.Combine(fakeBin, "fixture-signing.key"), "fixture-key\n");
            MakeExecutable(Path.Combine(fakeBin, "git"));
            MakeExecutable(Path.Combine(fakeBin, "minisign"));

            var outputDirectory = Path.Combine(fixtureRoot, "dist");
            using var process = new System.Diagnostics.Process();
            process.StartInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "/usr/bin/bash",
                WorkingDirectory = fixtureRoot,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            process.StartInfo.ArgumentList.Add(builderPath);
            process.StartInfo.ArgumentList.Add("--version");
            process.StartInfo.ArgumentList.Add(version);
            process.StartInfo.ArgumentList.Add("--output-dir");
            process.StartInfo.ArgumentList.Add(outputDirectory);
            process.StartInfo.ArgumentList.Add("--signing-key");
            process.StartInfo.ArgumentList.Add(Path.Combine(fakeBin, "fixture-signing.key"));
            process.StartInfo.ArgumentList.Add("--tag-signer-fingerprint");
            process.StartInfo.ArgumentList.Add(fingerprint);
            process.StartInfo.Environment["PATH"] =
                fakeBin + Path.PathSeparator + (Environment.GetEnvironmentVariable("PATH") ?? string.Empty);
            process.StartInfo.Environment["MINISIGN_MARKER"] = markerPath;

            Assert.True(process.Start(), "Release builder fixture process must start");
            var standardOutput = process.StandardOutput.ReadToEnd();
            var standardError = process.StandardError.ReadToEnd();
            process.WaitForExit();
            var combinedOutput = standardOutput + Environment.NewLine + standardError;

            Assert.NotEqual(0, process.ExitCode);
            Assert.Contains("Release tag signature: PASS", combinedOutput, StringComparison.Ordinal);
            Assert.Contains(
                "checked-in install-manifest.sha256 differs from the canonical release content manifest.",
                combinedOutput,
                StringComparison.Ordinal);
            Assert.False(
                File.Exists(markerPath),
                "Signed-mode manifest drift must fail before minisign is invoked.");
        }
        finally
        {
            if (Directory.Exists(fixtureRoot))
                Directory.Delete(fixtureRoot, recursive: true);
            if (Directory.Exists(fakeBin))
                Directory.Delete(fakeBin, recursive: true);
            if (File.Exists(markerPath))
                File.Delete(markerPath);
        }
    }

    // ── R10 behavioral regression tests ──────────────────────────

    /// <summary>
    /// Creates a fixture repo with the release bootstrap,
    /// and a valid checked-in manifest, then runs the release builder in
    /// signed mode.  Returns (combinedOutput, exitCode, markerPath).
    /// </summary>
    private static (string output, int exitCode, string markerPath) RunSignedBuildInFixture(
        string fixtureRoot,
        string fakeBin,
        string version = "v9.9.9",
        string fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567")
    {
        var markerPath = Path.Combine(Path.GetTempPath(), $"sealforge-minisig-called-{Guid.NewGuid():N}");

        var outputDirectory = Path.Combine(fixtureRoot, "dist");
        using var process = new System.Diagnostics.Process();
        process.StartInfo = new System.Diagnostics.ProcessStartInfo
        {
            FileName = "/usr/bin/bash",
            WorkingDirectory = fixtureRoot,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        process.StartInfo.ArgumentList.Add(Path.Combine(fixtureRoot, "tests", "ci", "build-release.sh"));
        process.StartInfo.ArgumentList.Add("--version");
        process.StartInfo.ArgumentList.Add(version);
        process.StartInfo.ArgumentList.Add("--output-dir");
        process.StartInfo.ArgumentList.Add(outputDirectory);
        process.StartInfo.ArgumentList.Add("--signing-key");
        process.StartInfo.ArgumentList.Add(Path.Combine(fakeBin, "fixture-signing.key"));
        process.StartInfo.ArgumentList.Add("--tag-signer-fingerprint");
        process.StartInfo.ArgumentList.Add(fingerprint);
        process.StartInfo.Environment["PATH"] =
            fakeBin + Path.PathSeparator + (Environment.GetEnvironmentVariable("PATH") ?? string.Empty);
        process.StartInfo.Environment["MINISIGN_MARKER"] = markerPath;

        Assert.True(process.Start(), "Fixture release builder must start");
        var standardOutput = process.StandardOutput.ReadToEnd();
        var standardError = process.StandardError.ReadToEnd();
        process.WaitForExit();
        var combinedOutput = standardOutput + Environment.NewLine + standardError;
        return (combinedOutput, process.ExitCode, markerPath);
    }

    /// <summary>
    /// Sets up a minimal fixture repo: copies build-release.sh, version-grammar.sh,
    /// bootstrap.sh; creates install-manifest.sha256 with <paramref name="manifestContent"/>;
    /// git init, add, commit, and annotated tag.  Returns (fixtureRoot, fakeBin).
    /// The caller is responsible for cleanup.
    /// </summary>
    private static (string fixtureRoot, string fakeBin) SetupFixtureRepo(
        string sourceRoot,
        string manifestContent,
        string version = "v9.9.9",
        string fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567",
        bool addManifestToGit = true,
        bool makeManifestSymlink = false,
        string symlinkTarget = "")
    {
        var fixtureRoot = Path.Combine(Path.GetTempPath(), $"sealforge-release-fixture-{Guid.NewGuid():N}");
        var fakeBin = Path.Combine(Path.GetTempPath(), $"sealforge-release-tools-{Guid.NewGuid():N}");
        var ciDirectory = Path.Combine(fixtureRoot, "tests", "ci");
        Directory.CreateDirectory(ciDirectory);
        Directory.CreateDirectory(Path.Combine(fixtureRoot, "deploy", "scripts"));
        Directory.CreateDirectory(fakeBin);

        File.Copy(Path.Combine(sourceRoot, "tests", "ci", "build-release.sh"),
                  Path.Combine(ciDirectory, "build-release.sh"));
        File.Copy(Path.Combine(sourceRoot, "deploy", "scripts", "version-grammar.sh"),
                  Path.Combine(fixtureRoot, "deploy", "scripts", "version-grammar.sh"));
        Directory.CreateDirectory(Path.Combine(fixtureRoot, "scripts"));
        File.Copy(Path.Combine(sourceRoot, "scripts", "bootstrap.sh"), Path.Combine(fixtureRoot, "scripts", "bootstrap.sh"));
        MakeExecutable(Path.Combine(ciDirectory, "build-release.sh"));

        RunGit(fixtureRoot, "init");
        RunGit(fixtureRoot, "config", "user.name", "SealForge fixture");
        RunGit(fixtureRoot, "config", "user.email", "fixture@example.invalid");

        var manifestPath = Path.Combine(fixtureRoot, "install-manifest.sha256");
        if (makeManifestSymlink)
        {
            // Create the symlink target file first, then the symlink.
            // The symlink must point somewhere so that filesystem -f resolves it.
            File.WriteAllText(Path.Combine(fixtureRoot, ".git", "canonical-manifest"), manifestContent);
            File.CreateSymbolicLink(manifestPath, Path.Combine(".git", "canonical-manifest"));
        }
        else
        {
            File.WriteAllText(manifestPath, manifestContent);
        }

        var addArgs = new List<string>
        {
            "add",
            "tests/ci/build-release.sh",
            "deploy/scripts/version-grammar.sh",
            "scripts/bootstrap.sh",
        };
        if (addManifestToGit)
            addArgs.Add("install-manifest.sha256");
        RunGit(fixtureRoot, addArgs.ToArray());

        RunGit(fixtureRoot, "commit", "-m", "fixture release tree");
        RunGit(fixtureRoot, "tag", "-a", version, "-m", "fixture release tag");

        // Fake git: only intercept verify-tag; delegate everything else to real git.
        var fakeGitScript = string.Format(
            "#!/usr/bin/env bash{0}set -Eeuo pipefail{0}if [[ \"${{1:-}}\" == verify-tag ]]; then{0}    printf '%s{1}' '[GNUPG:] VALIDSIG {2} 1 10 00 0 0 0 0 0 0 0'{0}    exit 0{0}fi{0}exec /usr/bin/git \"$@\"{0}",
            Environment.NewLine, "\\n", fingerprint);
        File.WriteAllText(Path.Combine(fakeBin, "git"), fakeGitScript);
        File.WriteAllText(
            Path.Combine(fakeBin, "minisign"),
            """
            #!/usr/bin/env bash
            set -Eeuo pipefail
            : > "${MINISIGN_MARKER:?}"
            exit 99
            """);
        File.WriteAllText(Path.Combine(fakeBin, "fixture-signing.key"), "fixture-key\n");
        MakeExecutable(Path.Combine(fakeBin, "git"));
        MakeExecutable(Path.Combine(fakeBin, "minisign"));

        return (fixtureRoot, fakeBin);
    }

    [Fact]
    public void ReleaseBuilder_SignedModeRejectsAssumeUnchangedWorktreeBypass()
    {
        // R10-F1 regression: assume-unchanged flags hide dirty worktree bytes.
        // The defense-in-depth check must reject before minisign is invoked.
        var sourceRoot = FindRepoRoot();
        string fixtureRoot = "", fakeBin = "", markerPath = "";
        try
        {
            (fixtureRoot, fakeBin) = SetupFixtureRepo(
                sourceRoot,
                "# SealForge v9.9.9 release manifest\n0000000000000000000000000000000000000000000000000000000000000000  0640  a  sealforge-v9.9.9.tar.gz\n");

            // Create and track README.md so assume-unchanged can apply.
            var readmePath = Path.Combine(fixtureRoot, "README.md");
            File.WriteAllText(readmePath, "# Original README\n");
            RunGit(fixtureRoot, "add", "README.md");
            RunGit(fixtureRoot, "commit", "-m", "add README");

            // Modify README.md on disk and regenerate manifest to match,
            // then mark both assume-unchanged.
            readmePath = Path.Combine(fixtureRoot, "README.md");
            File.WriteAllText(readmePath, "# Modified README — dirty worktree\n");
            // Compute SHA-256 of the modified README.
            var sha = System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes("# Modified README — dirty worktree\n"));
            var hexDigest = Convert.ToHexStringLower(sha);
            var newManifest = $"# SealForge v9.9.9 release manifest\n" +
                              "0000000000000000000000000000000000000000000000000000000000000000  0640  a  sealforge-v9.9.9.tar.gz\n" +
                              $"{hexDigest}  0640  f  README.md\n";
            File.WriteAllText(Path.Combine(fixtureRoot, "install-manifest.sha256"), newManifest);
            RunGit(fixtureRoot, "update-index", "--assume-unchanged", "README.md", "install-manifest.sha256");

            var (output, exitCode, marker) = RunSignedBuildInFixture(fixtureRoot, fakeBin);
            markerPath = marker;

            Assert.NotEqual(0, exitCode);
            Assert.Contains("assume-unchanged", output, StringComparison.Ordinal);
            Assert.False(
                File.Exists(markerPath),
                "assume-unchanged worktree bypass must fail before minisign is invoked");
        }
        finally
        {
            if (Directory.Exists(fixtureRoot))
                Directory.Delete(fixtureRoot, recursive: true);
            if (Directory.Exists(fakeBin))
                Directory.Delete(fakeBin, recursive: true);
            if (File.Exists(markerPath))
                File.Delete(markerPath);
        }
    }

    [Fact]
    public void ReleaseBuilder_SignedModeRejectsIgnoredUntrackedManifest()
    {
        // R10-F2 regression (a): manifest absent at HEAD but present as an
        // ignored untracked file → signed build must fail before minisign.
        var sourceRoot = FindRepoRoot();
        string fixtureRoot = "", fakeBin = "", markerPath = "";
        try
        {
            (fixtureRoot, fakeBin) = SetupFixtureRepo(
                sourceRoot,
                "# SealForge v9.9.9 release manifest\n0000000000000000000000000000000000000000000000000000000000000000  0640  a  sealforge-v9.9.9.tar.gz\n",
                addManifestToGit: false);

            // install-manifest.sha256 exists on disk but is not tracked;
            // add it to .git/info/exclude so status stays clean.
            var excludeDir = Path.Combine(fixtureRoot, ".git", "info");
            Directory.CreateDirectory(excludeDir);
            File.WriteAllText(Path.Combine(excludeDir, "exclude"), "install-manifest.sha256\n");

            var (output, exitCode, marker) = RunSignedBuildInFixture(fixtureRoot, fakeBin);
            markerPath = marker;

            Assert.NotEqual(0, exitCode);
            Assert.Contains("not tracked at HEAD", output, StringComparison.Ordinal);
            Assert.False(
                File.Exists(markerPath),
                "ignored untracked manifest must fail before minisign is invoked");
        }
        finally
        {
            if (Directory.Exists(fixtureRoot))
                Directory.Delete(fixtureRoot, recursive: true);
            if (Directory.Exists(fakeBin))
                Directory.Delete(fakeBin, recursive: true);
            if (File.Exists(markerPath))
                File.Delete(markerPath);
        }
    }

    [Fact]
    public void ReleaseBuilder_SignedModeRejectsTrackedSymlinkManifest()
    {
        // R10-F2 regression (b): manifest at HEAD is a tracked symlink →
        // signed build must fail before minisign.
        var sourceRoot = FindRepoRoot();
        string fixtureRoot = "", fakeBin = "", markerPath = "";
        try
        {
            (fixtureRoot, fakeBin) = SetupFixtureRepo(
                sourceRoot,
                "# SealForge v9.9.9 release manifest\n0000000000000000000000000000000000000000000000000000000000000000  0640  a  sealforge-v9.9.9.tar.gz\n",
                addManifestToGit: true,
                makeManifestSymlink: true,
                symlinkTarget: Path.Combine(".git", "canonical-manifest"));

            var (output, exitCode, marker) = RunSignedBuildInFixture(fixtureRoot, fakeBin);
            markerPath = marker;

            Assert.NotEqual(0, exitCode);
            Assert.Contains("not a regular file", output, StringComparison.Ordinal);
            Assert.False(
                File.Exists(markerPath),
                "tracked symlink manifest must fail before minisign is invoked");
        }
        finally
        {
            if (Directory.Exists(fixtureRoot))
                Directory.Delete(fixtureRoot, recursive: true);
            if (Directory.Exists(fakeBin))
                Directory.Delete(fakeBin, recursive: true);
            if (File.Exists(markerPath))
                File.Delete(markerPath);
        }
    }

    [Fact]
    public void ReleaseBuilder_SignedModeProceedsWithNormalTrackedManifest()
    {
        // R10-F2 regression (c): normal tracked manifest → signed build
        // proceeds to minisign invocation (marker created).
        var sourceRoot = FindRepoRoot();
        string fixtureRoot = "", fakeBin = "", markerPath = "";
        try
        {
            // Need a manifest that matches what the builder will produce.
            // Build a real manifest first via --check, then use it.
            var preflightFixture = Path.Combine(Path.GetTempPath(), $"sealforge-release-pre-{Guid.NewGuid():N}");
            var preflightCi = Path.Combine(preflightFixture, "tests", "ci");
            Directory.CreateDirectory(preflightCi);
            Directory.CreateDirectory(Path.Combine(preflightFixture, "deploy", "scripts"));
            File.Copy(Path.Combine(sourceRoot, "tests", "ci", "build-release.sh"),
                      Path.Combine(preflightCi, "build-release.sh"));
            File.Copy(Path.Combine(sourceRoot, "deploy", "scripts", "version-grammar.sh"),
                      Path.Combine(preflightFixture, "deploy", "scripts", "version-grammar.sh"));
            Directory.CreateDirectory(Path.Combine(preflightFixture, "scripts"));
            File.Copy(Path.Combine(sourceRoot, "scripts", "bootstrap.sh"), Path.Combine(preflightFixture, "scripts", "bootstrap.sh"));
            MakeExecutable(Path.Combine(preflightCi, "build-release.sh"));

            RunGit(preflightFixture, "init");
            RunGit(preflightFixture, "config", "user.name", "SealForge fixture");
            RunGit(preflightFixture, "config", "user.email", "fixture@example.invalid");
            RunGit(preflightFixture, "add",
                "tests/ci/build-release.sh",
                "deploy/scripts/version-grammar.sh",
                "scripts/bootstrap.sh");
            RunGit(preflightFixture, "commit", "-m", "fixture tree");

            var preflightOutput = Path.Combine(Path.GetTempPath(), $"sealforge-preflight-out-{Guid.NewGuid():N}");
            Directory.CreateDirectory(preflightOutput);
            using (var proc = new System.Diagnostics.Process())
            {
                proc.StartInfo = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "/usr/bin/bash",
                    WorkingDirectory = preflightFixture,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                };
                proc.StartInfo.ArgumentList.Add(Path.Combine(preflightCi, "build-release.sh"));
                proc.StartInfo.ArgumentList.Add("--version");
                proc.StartInfo.ArgumentList.Add("v9.9.9");
                proc.StartInfo.ArgumentList.Add("--check");
                proc.StartInfo.ArgumentList.Add("--output-dir");
                proc.StartInfo.ArgumentList.Add(preflightOutput);
                Assert.True(proc.Start());
                proc.WaitForExit();
            }
            var generatedManifest = File.ReadAllText(Path.Combine(preflightOutput, "install-manifest.sha256"));

            Directory.Delete(preflightFixture, recursive: true);
            Directory.Delete(preflightOutput, recursive: true);

            // Now the real fixture with the correctly matched manifest.
            (fixtureRoot, fakeBin) = SetupFixtureRepo(
                sourceRoot,
                generatedManifest,
                addManifestToGit: true);

            var (output, exitCode, marker) = RunSignedBuildInFixture(fixtureRoot, fakeBin);
            markerPath = marker;

            Assert.Contains("Release tag signature: PASS", output, StringComparison.Ordinal);
            Assert.True(
                File.Exists(markerPath),
                "normal tracked manifest must reach minisign invocation");
        }
        finally
        {
            if (Directory.Exists(fixtureRoot))
                Directory.Delete(fixtureRoot, recursive: true);
            if (Directory.Exists(fakeBin))
                Directory.Delete(fakeBin, recursive: true);
            if (File.Exists(markerPath))
                File.Delete(markerPath);
        }
    }
}

public sealed class WebAssemblyBoundaryTests
{
    [Fact]
    public void ProgramCs_DoesNotReferenceWorkerJsignAssembly()
    {
        var webAssembly = typeof(SealForge.Web.Components.Layout.MainLayout).Assembly;
        var referencedAssemblies = webAssembly.GetReferencedAssemblies()
            .Select(a => a.Name)
            .ToList();
        Assert.DoesNotContain("SealForge.Worker.Jsign", referencedAssemblies);
    }
}
