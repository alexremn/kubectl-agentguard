# Releasing

A tag starts the `release` workflow.

1. `make check test-integration e2e vuln release-dry-run`, and CI is green on `main`. `CHANGELOG.md` has the entries of "Unreleased" under the new version and its date.
2. Tag a commit of `main` and push the tag:

   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```

   The workflow runs CI. Then GoReleaser builds the archives, SBOMs and signed checksums, creates a **draft** release, and writes the cask to `alexremn/homebrew-tap` and the krew manifest to `alexremn/krew-plugins`. The download links in both work only once the draft is published, so do not leave it waiting.
3. Review the draft and publish it: `gh release edit v0.1.0 --draft=false`.
4. Run the `release-smoke` workflow, which installs the release through the Action on Linux and macOS. Move its tag by hand first.

## Once, before the first release

- The secret `HOMEBREW_TAP_GITHUB_TOKEN`: a fine-grained token for `alexremn/homebrew-tap` alone, with read and write access to its contents. The workflow stops before it builds anything if the secret is missing.
- The secret `KREW_INDEX_GITHUB_TOKEN`: the same kind of token for `alexremn/krew-plugins`, the krew index of this project. The workflow stops in the same way without it. The plugin is not in krew-index, so there is nothing to submit there.
