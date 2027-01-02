# Release

Development uses one branch, `main`. A release is a tag `vMAJOR.MINOR.PATCH` on a
commit of `main`. The version is in one place, `Cargo.toml`.

The order of the repositories is: `courier`, then `courier-zephyr` and
`courier-mobile`, then `courier-inspector`, then `dovecave-zephyr-sdk`. Each one
refers to a released tag and its commit hash.

1. Run `scripts/ci.sh`.
2. Set the version in `Cargo.toml` and run `cargo check --workspace`. This updates
   `Cargo.lock`. Write the section of the version in `CHANGELOG.md`.
3. Push the commit to `main` and wait for the workflow `ci`.
4. Start the workflow `release` by hand on `main`. It builds and tests all files
   and publishes nothing.

   ```
   gh workflow run release.yml --ref main
   ```

5. Push the tag.

   ```
   git tag -a v0.3.0 -m "Courier 0.3.0"
   git push <remote> v0.3.0
   ```

   The workflow `release` builds from the tag, runs all checks, attests the files
   and makes a draft of the release. If a job waits too long for a macOS runner,
   use `gh run rerun <run> --failed`.
6. Check the draft. The script loads the files and compares the sums and the
   attestation.

   ```
   scripts/release.sh verify v0.3.0
   ```

7. Start one of the programs, then publish the draft.

   ```
   gh release edit v0.3.0 --draft=false
   ```

GitHub does not permit a change of a published release or of its tag. To correct
a release, make the next version.
