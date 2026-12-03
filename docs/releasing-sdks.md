# Releasing the SDKs

Both packages are called `verdyx`:

| | Package | Source |
|---|---|---|
| npm | [npmjs.com/package/verdyx](https://www.npmjs.com/package/verdyx): the SDK, the `verdyx` command and the MCP server | `sdk/typescript` |
| PyPI | [pypi.org/project/verdyx](https://pypi.org/project/verdyx/): the Python SDK | `sdk/python` |

Versions are released together, with the same number on both.

New versions are published by `.github/workflows/publish-sdk.yml` when a GitHub release tagged `sdk-v<version>` is published.
- **No tokens:** npm and PyPI trust that workflow directly ("trusted publishing").
- **Provenance:** npm shows that each version was built on GitHub from a specific commit.

## One-time setup

### npm

On [npmjs.com](https://www.npmjs.com/package/verdyx), go to **verdyx → Settings → Trusted Publisher → GitHub Actions**:
- Organization or user: `deep60`
- Repository: `Verdyx`
- Workflow filename: `publish-sdk.yml`
- Environment: leave empty

Then, under **Publishing access**, choose **Require two-factor authentication and disallow tokens**. After that, only the workflow (or you, with 2FA) can publish.

### PyPI

1. **GitHub:** repository **Settings → Environments → New environment** named `pypi`.
   - Optional: add yourself as a required reviewer, so every PyPI upload waits for your click.
2. **PyPI:** on [pypi.org](https://pypi.org/manage/project/verdyx/settings/publishing/), go to **verdyx → Manage → Publishing → Add a new publisher → GitHub**:
   - Owner: `deep60`
   - Repository: `Verdyx`
   - Workflow name: `publish-sdk.yml`
   - Environment name: `pypi`
3. Remove any PyPI API tokens you no longer need. The workflow doesn't use them.

## Releasing a version

1. In a PR, set the new version in both:
   - `sdk/typescript/package.json`: `"version"`
   - `sdk/python/pyproject.toml`: `version`

   Use [semantic versioning](https://semver.org): a patch for fixes (0.1.1), a minor version for new features (0.2.0).
2. Merge it.
3. Publish the release:

   ```bash
   gh release create sdk-v0.1.1 --repo deep60/Verdyx --target main --title "SDK 0.1.1" --notes "What changed"
   ```

4. Watch **Actions → Publish SDKs**. It:
   - checks that the tag matches both versions
   - runs both test suites
   - publishes to npm and PyPI

   A registry that already has the version is skipped, so if one side failed you can re-run the workflow.

The GitHub Action (`action/`) runs the CLI from this repository, not from npm, so it isn't affected by releases.
