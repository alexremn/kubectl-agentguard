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

   Until [krew-index #6891](https://github.com/kubernetes-sigs/krew-index/pull/6891), which adds the plugin, is merged, the bot would open a second pull request next to it. So pause the workflow while you publish:

   ```sh
   gh workflow disable krew.yml
   gh workflow list --all   # go on when krew is disabled_manually; this can take a moment
   gh release edit v0.1.0 --draft=false
   sleep 60   # the release event can still start a run seconds after publishing
   gh run list --workflow krew.yml --limit 1   # a run newer than the publish? cancel it: gh run cancel <id>
   gh workflow enable krew.yml
   ```

   Then change the version, the URLs and the `sha256` values in #6891 by hand. Delete this note once #6891 is merged.
4. Run the `release-smoke` workflow, which installs the release through the Action on Linux and macOS. Move its tag by hand first.

## Once, before the first release

- The secret `HOMEBREW_TAP_GITHUB_TOKEN`: a fine-grained token for `alexremn/homebrew-tap` alone, with read and write access to its contents. The workflow stops before it builds anything if the secret is missing.
- krew accepts a new plugin only by a pull request made by hand. Its manifest is `.krew.yaml` with the version, the URLs and the `sha256` values of the first release filled in. Later releases go through the bot.
