# Releasing

**The tag lands on the head of `main`.** The release workflow sets it
there, on the commit that was checked, and it can be set from the web
interface, which cannot tag an arbitrary commit — it tags a branch, and
takes its head. So the release is whatever `main` is at the moment of
tagging, and everything below follows from that:

* The version bump and the closed `## vX.Y.Z` section must be in the
  **last commit before the tag**, not in some earlier one.
* There is no tagging a milestone after the fact. A version whose commit
  has already been built on is not a release any more; it stays a
  milestone in the CHANGELOG and ships inside the next version that does
  get tagged. `v0.2.0` … `v0.7.0` went this way, and `v0.7.1` is the tag
  that carries them. A release announces what its own version changed —
  the whole story is the CHANGELOG, which the notes link.
* Nothing lands on `main` between "CI is green" and the tag.

1. Update `version` in the workspace `Cargo.toml` and add a section
   `## vX.Y.Z — date` to `CHANGELOG.md` (and `CHANGELOG.uk.md`). Fold
   whatever `## Unreleased` holds into it: after the tag it is released,
   whether or not the section said so. The version is also in the
   manual pages (`.Os zvolrescue X.Y.Z` in `man/*.1`; `tests/man-check.sh`
   refuses a page at another version), in `pkgver` of
   `packaging/aur/PKGBUILD` (then `packaging/aur/srcinfo.sh >
   packaging/aur/.SRCINFO`) and in `DISTVERSION` of
   `packaging/freebsd/sysutils/zvolrescue/Makefile`, and in
   `fuzz/Cargo.lock` (`cargo metadata --manifest-path fuzz/Cargo.toml
   --format-version 1 >/dev/null` puts the workspace crates there at the
   new version and changes nothing else); `SPEC.md`'s header
   and §10 and the README status line say which version the documents
   describe. Leave the PKGBUILD's `sha256sums` at `SKIP` and the port's
   `distinfo` as it is: both hash the tag's tarball, which does not exist
   yet, and the release workflow writes them after the tag and pushes
   that one commit to `main` (step 7).
2. Make sure CI is green on `main`, and that nothing has been pushed
   since the run that went green. Then run the full check on that same
   commit: **Actions → Real-world (kernel ZFS) → Run workflow** with
   `only: published-held-out ubuntu debian freebsd mfsbsd` — every
   published image, each with every manifest that names it, the
   held-out ones (G4) too, and `sat-scale-v1` and `sat-large-v1`, which
   have no others; and the matrix on every kernel the workflow has
   (A to D, F7, H and R on Ubuntu, Debian and FreeBSD, E3 and H1 on
   mfsBSD). The kernels are part of the check: with only the images in
   it, the matrix did not run from v0.9.9 to v0.9.18, and one of its
   scenarios had failed for that long before anything said so. It takes
   about an hour, and this is the only time it runs whole: between
   releases the published images are judged with `only: published`, by
   hand, when the tool or the manifests change, and the kernels with
   `only: ubuntu debian freebsd mfsbsd` when the matrix's scripts do. A
   verdict outside its expected category fails the job, and the release
   waits for the fix and a new check. The run's row in [REALWORLD-TESTS.md](REALWORLD-TESTS.md)
   goes in after the tag, since nothing lands on `main` between the
   check and the tag.
   And say, to whoever is about to tag, where the wait for `1.0.0`
   stands: how many of the three incidents are recorded
   ([REALWORLD-TESTS.md](REALWORLD-TESTS.md#incidents), "Recorded so
   far"), and that one takes a pool that has been in real use and a
   volume in it that can be lost. The project has no such pool, and a
   release is when that is said again; the release's notes say it too,
   from the same line.
3. Start the release: **Actions → Release → Run workflow** from `main`,
   with the new tag, `vX.Y.Z`, as the input — or

   ```sh
   gh api -X POST repos/click0/zvolrescue/actions/workflows/release.yml/dispatches \
     -f ref=main -f 'inputs[tag]=vX.Y.Z' -f 'inputs[dry_run]=true'
   ```

   first, which checks and sets nothing, and then the same without
   `dry_run`. The workflow asks `packaging/release-check.sh` whether the
   commit may be released: the version and the sections of both
   changelogs are the tag's, the commit is on `main`, CI is green on it,
   and so is the *whole* check of step 2 — a run of parts of it does not
   count. Any reason against is printed and stops it. Then it sets the
   tag, and starts itself again at the tag, which is the run that builds,
   signs and publishes. `target` names another commit of `main` than its
   head, for when something has landed since the check.

   Whoever makes the release decides that there is one: a session working
   on this repository starts the workflow when it is told to release, and
   not before.

   The tag can still be set by hand, and does the same: from the web,
   **Releases → Draft a new release → Choose a tag →** type `vX.Y.Z` **→
   Create new tag on publish**, target `main`, then publish; or from a
   checkout, `git tag -a vX.Y.Z -m "zvolrescue vX.Y.Z"` and `git push
   origin vX.Y.Z`. Nothing is checked then: the tag is there.

   The tag is `vX.Y.Z` — no dot after the `v`, which is what the release
   is named and linked by. The workflow sets no other. A mistyped tag
   set by hand (`v.X.Y.Z`, `VX.Y.Z`) still releases the right version:
   the workflow normalises it for the file names and the CHANGELOG
   lookup, and warns in the job log. What it cannot fix is the tag in the
   URLs — the release page then links to a tag that does not exist. Fix
   it by deleting the tag and the release and releasing again:

   ```sh
   git push origin :refs/tags/v.X.Y.Z
   # delete the release on GitHub (Releases → Edit → Delete)
   ```

4. Do not create the release page by hand. The workflow creates the
   release as a **draft**, uploads every file into it, checks that the
   draft carries all of them, and only then publishes it. That order
   matters because of **release immutability** (Settings → General →
   Releases — “Disallow assets and tags from being modified once a
   release is published”): with that setting on, a published release is
   frozen, and attaching a file to it, renaming it or rewriting its
   notes is refused with a bare 403 even when the token has
   `contents: write`. A draft is still editable, so everything happens
   before the freeze. If a release for the tag already exists, the job
   tries to complete it and, if GitHub refuses, says what to do: delete
   that release (the tag can stay) and cut it again as in step 6.

6. To re-cut a release for a tag that is already pushed — a release that
   came out empty, or one made by a version of this workflow that had a
   bug — delete the release on GitHub (Releases → Edit → Delete; leave
   the tag alone) and start **Actions → Release → Run workflow** from
   `main`, giving the tag (`v0.2.0`) as the input. A tag carries the
   workflow file as it was when the tag was made, so re-running the old
   run would repeat the old behaviour; a manual run takes the workflow
   from the branch it is started on and checks out the tag for the
   source. No tag is moved, and nothing is rebuilt from different code.

7. `.github/workflows/release.yml` builds static binaries
   (`x86_64-linux-musl`, `aarch64-linux-musl`, `amd64-freebsd`), writes
   `SHA256SUMS`, signs it, takes the tag's section of `CHANGELOG.md` as
   the release notes and publishes a GitHub release — marked pre-release
   when the tag carries a suffix (`-alpha.1`, `-rc.1`).

   The signature is keyless (SPEC N-07): `cosign sign-blob` with a
   short-lived certificate that Sigstore's Fulcio issues to the workflow
   run against GitHub's OIDC token, so nobody holds a key and there is
   no secret to configure. The certificate names the workflow file and
   the ref it ran for, and that is what a verifier checks:

   ```sh
   cosign verify-blob --bundle SHA256SUMS.sigstore.json \
     --certificate-identity https://github.com/click0/zvolrescue/.github/workflows/release.yml@refs/tags/vX.Y.Z \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
   ```

   A release re-cut by hand (step 6) is signed under `refs/heads/main`
   instead, and its notes say so. The workflow verifies its own
   signature before publishing, and each binary also gets a GitHub
   build-provenance attestation (`gh attestation verify <file> --repo
   click0/zvolrescue`).

   Two things in it are written by hand and have to be kept up. The
   release **title** is `zvolrescue vX.Y.Z — <the section's lead line>`,
   taken from the `**…**` that opens the CHANGELOG section, so give
   every section one. And the **Downloads** table names each program and
   what it is for; the list lives in the workflow, and the job fails if
   it does not match the binaries the build actually produced — a new
   companion tool means a new line there, not a release that ships a
   binary its own notes never mention.

   After the release is published, one more job hashes every crate
   and the tag's tarball for the port's `distinfo`
   (`packaging/freebsd/distinfo.sh`, in the order and under the names
   `make makesum` writes them) and the PKGBUILD's `sha256sums`
   (`packaging/aur/update.sh`), and pushes the result to `main` as a
   commit of its own — only while `main` is still at the released
   version, so a re-cut of an old tag never rewrites the packaging of a
   newer `main`. Until that commit lands, the port and the PKGBUILD in
   `main` name the new version with the old checksums; CI does not
   depend on either (it regenerates them for the commit under test).

Version numbers follow SemVer. The first cut was `v0.1.0-alpha.1`; from
then on every release is a plain minor bump — `v0.2.0`, `v0.3.0`, … — with
no pre-release suffix (a suffixed tag is still supported and is marked
pre-release on GitHub). Patch versions are for fixes to a released minor.
Until 1.0 the release notes carry the validation caveat automatically, and
[REALWORLD-TESTS.md](REALWORLD-TESTS.md) says what a release was actually
tried on. `1.0.0` waits for the three incidents recorded there
(its section [Incidents](REALWORLD-TESTS.md#incidents)), as SPEC §10
says, and not for a date.
