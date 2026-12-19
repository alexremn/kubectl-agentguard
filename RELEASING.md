# Releasing

A tag starts the `release` workflow.

1. `make check test-integration e2e vuln release-dry-run`, and CI is green on `main`. `CHANGELOG.md` has the entries of "Unreleased" under the new version and its date.
2. Tag a commit of `main` and push the tag:

   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```

   The workflow runs CI. Then GoReleaser builds the archives, SBOMs and signed checksums, creates a **draft** release and writes the cask to `alexremn/homebrew-tap`. The cask's download links work only once the draft is published, so do not leave it waiting.
3. Review the draft and publish it: `gh release edit v0.1.0 --draft=false`. This starts the `krew` workflow, in which krew-release-bot opens a pull request to krew-index.
4. Run the `release-smoke` workflow, which installs the release through the Action on Linux and macOS. Move its tag by hand first. For the first release after v0.1.0, also remove `/action` from the path.

## Once, before the first release

- The secret `HOMEBREW_TAP_GITHUB_TOKEN`: a fine-grained token for `alexremn/homebrew-tap` alone, with read and write access to its contents. The workflow stops before it builds anything if the secret is missing.
- krew accepts a new plugin only by a pull request made by hand. Its manifest is `.krew.yaml` with the version, the URLs and the `sha256` values of the first release filled in. Later releases go through the bot.
