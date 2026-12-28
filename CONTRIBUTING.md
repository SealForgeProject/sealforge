# Contributing

Open an issue or contact the maintainers before non-trivial or structural
changes so scope and approach can be agreed.

* Keep changes focused and follow the existing layer boundaries.
* Update affected callers, tests, and documentation.
* Run the relevant build and test scope before handing off; see
  [docs/developer/testing.md](docs/developer/testing.md).
* Never include PINs, private keys, API keys, recovery codes, or production
  data in issues, commits, logs, or screenshots.

Security reports are handled separately; see [SECURITY.md](SECURITY.md).
For development setup and repository structure, see
[docs/developer/development.md](docs/developer/development.md) and [README.md](README.md).

## Commit messages and pull requests

Commit messages and pull request titles follow
[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```text
type(scope): lowercase imperative summary
```

Use `feat`, `fix`, `docs`, `refactor`, `test`, `ci`, `build`, `chore`, `perf` or
`revert`. `scope` is optional and names the affected area, such as `web`, `tui`,
`cli`, `site`, `msbuild` or `deps`. Keep the summary in English, lowercase and
imperative, without a trailing period, and add a body when the change needs
context. Mark a breaking change with `!` after the type or scope, or with a
`BREAKING CHANGE:` footer. Release commits use `chore(release): <version>`.

Pull requests are squash-merged and the pull request title becomes the commit
subject, so the title follows the same format. Do not put tracking or work-item
numbers in commit messages or pull request titles.
