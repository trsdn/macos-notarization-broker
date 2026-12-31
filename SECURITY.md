# Security policy and deployment requirements

## Trust model

The application repositories and everything they fetch during compilation
are untrusted. Their code may run only in the `build` job, which has:

- no Apple secrets;
- no Developer ID certificate;
- no protected environment;
- no write permissions; and
- an ephemeral runner that is discarded before preflight and signing.

The unsigned artifact is also untrusted. A fresh secretless job validates and
sanitizes it. The privileged job checks out only the broker repository at the
workflow commit, downloads the exact immutable artifact ID produced by
preflight, repeats validation before certificate import, and uses only
`scripts/broker.py` for privileged operations.

The broker validates identity and structure, not application behavior. An
authorized release request can still sign malicious application logic if it is
present in the resolved commit or its pinned build dependencies.

The repository also runs a continuous integration workflow
(`.github/workflows/ci.yml`) on pull requests and pushes to `main`. It is
deliberately outside the signing trust boundary: it has no Apple secrets, no
protected environment, and read-only permissions, and it only runs the tests and
static checks in this repository. `scripts/validate-repository.py` rejects
secrets and environments in ordinary supporting workflows. It separately
enforces the exact privileged boundaries of `notarize.yml`,
`notarize-local.yml`, and the one-time sealed migration workflow below; these
are not blanket exemptions. Non-read permissions, unpinned actions and
untrusted-source execution remain forbidden in the privileged paths.

## Required repository settings

The checked-in workflow is only one part of the control plane. These settings
are configured on the repository and must stay in place:

1. Keep `main` as the default branch.
2. Protect `main` with a ruleset that:
   - requires pull requests for changes;
   - requires the `Tests and static validation` and `Unit tests on macOS` status
     checks to pass on the merge candidate;
   - dismisses stale approvals on new pushes and requires review threads to be
     resolved;
   - blocks force pushes and branch deletion; and
   - grants no bypass permission to any actor or role, including repository
     administrators.

   The rules apply to the repository owner as well: a direct push to `main` is
   rejected, and every change must land through a pull request whose checks
   passed. Relaxing a rule therefore requires an auditable change to the ruleset
   itself, not a silent bypass on a single merge.

   `.github/CODEOWNERS` assigns `.github/workflows/**`, `scripts/**`, and
   `profiles/**` to the repository owner. While a single maintainer owns the
   repository, code owner approval cannot be a hard ruleset requirement without
   forcing a bypass on every merge, which would also bypass the required status
   checks. Enable `require_code_owner_review` as soon as a second trusted
   maintainer exists.
3. Keep the five Apple values only in the `macos-signing` environment.
4. Restrict `macos-signing` to the `main` branch. It intentionally has **no**
   required reviewer: for a sole maintainer, an approval step is not real
   separation of duties, since the same person requests and approves — it
   was an operational pause, not a security boundary, and the actual gate is
   the immutable-identity dispatch check in item 8 below plus this
   repository's own PR-required, no-bypass branch protection. Removed
   2026-09-17 after it blocked `trsdn/OpenPromptr`'s first release on a
   confirmation click that added friction without adding protection. If a
   second trusted maintainer joins, reconsider: add a required reviewer
   other than the requester, and keep `prevent_self_review` enabled so the
   requester can't be their own approval.
5. Remove old repository-level Apple secrets.
6. Allow only GitHub-owned actions. The workflow additionally pins every
   action to a full commit SHA.
7. Keep Dependabot alerts, Dependabot security updates, secret scanning, and
   secret scanning push protection enabled.
8. Grant write/admin access only to trusted maintainers. The workflow itself
   accepts dispatch only when all of these are true:
   - event is `workflow_dispatch`;
   - repository is `trsdn/macos-notarization-broker`;
   - repository numeric ID is `1315404585`;
   - ref is `refs/heads/main`; and
   - actor numeric ID is `24534196`.

If ownership changes, update the repository and actor numeric IDs in a reviewed
change. Do not replace them with mutable login-name-only checks.

### Safe publication sequence

Some GitHub plans do not provide required reviewers or branch rules while a
repository is private. In that case:

1. Keep a local backup of the Apple credentials.
2. Delete all five repository-level secrets before changing visibility.
3. Make the repository public with Actions disabled, or do not dispatch it.
4. Configure the `macos-signing` environment, its `main` branch policy, and
   the `main` ruleset. (A required reviewer is optional — see item 4 above.)
5. Run `scripts/setup-secrets.sh` to store environment-scoped secrets.
6. Verify that `gh secret list --repo trsdn/macos-notarization-broker` does not
   list any of the five Apple secret names before enabling dispatch.

This repository does not automate or change repository visibility.

### One-time sealed signing-secret migration

The only additional credential-reading workflow allowed by static policy is
`migrate-signing-secrets.yml`. It is manual, owner-ID/main gated, and has exactly
one job protected by `macos-signing`. Its sole secret-consuming step passes the
five existing Apple values to the broker-owned migration script. It may not
check out or execute application source, grant write permissions, or use other
actions besides SHA-pinned checkout and ciphertext upload.

The operator pins GitHub's environment public key and key ID, verifies that the
workflow seals values directly to that key without logging plaintext, then
installs only the resulting sealed values through the environment-secret API.
Repository copies are removed only after the environment has all five values.
This explicitly approved recovery exception does not permit normal signing from
repository secrets and does not extend credential access to supporting CI or
untrusted builds. Disable or remove the migration workflow after completion.

## Fork and outside-user behavior

The notarization workflow has no `pull_request`, `pull_request_target`, `push`,
or scheduled triggers. GitHub requires write access to dispatch an upstream
manual workflow, and the workflow has an additional fixed actor gate.

A public fork can modify and run its own copy of the workflow, but a fork does
not receive the upstream `macos-signing` environment or its secrets. Its
repository numeric ID also fails the upstream identity gate.

A pull request from a fork does run the CI workflow. That workflow is secretless
and read-only, uses `pull_request` rather than `pull_request_target`, and
therefore executes untrusted contributor code only in a disposable, unprivileged
runner with no access to repository secrets or the `GITHUB_TOKEN` write scopes.

## Build attestation

The `attest` job in `notarize.yml` makes GitHub sign a SLSA build-provenance
statement about the profile-selected notarized `.dmg` and `.zip` files with
this workflow's OIDC identity, so anyone can check that a downloaded file was
produced by this workflow at a given broker commit:

```bash
gh attestation verify OpenSwitchr-X.Y.Z.dmg --repo trsdn/macos-notarization-broker
```

OpenWritr is the one profile exception: the broker attests its ZIP only and
must never attest either DMG. Its updater alias is byte-identical to the
versioned DMG, so both names share one digest; attesting either name would make
an attestation discoverable for the updater download and can crash OpenWritr
1.6.0 while AppUpdater loads its Sigstore roots
([trsdn/OpenWritr#31](https://github.com/trsdn/OpenWritr/issues/31)). Both DMG
artifact declarations therefore set `attest: false`; the ZIP retains the
default `true`. A `copy_of` must share its source's policy because attestation
lookup is digest-based, not filename-based, and profile validation rejects any
profile with no attested artifact.

It is the **only job in the workflow with write permissions**, and the permissions are
fixed: `attestations: write` and `id-token: write`, plus `actions: read` and
`contents: read`. It runs after `sign`, references no secret and no environment,
runs no shell, uses only two SHA-pinned actions, and fetches the notarized
artifact by the `sign` job's immutable artifact id, never by name, like every
other handoff here. It consumes only `attestation-subjects.sha256`, generated by
broker-owned signing code from final artifact bytes after notarization, stapling
and alias copying. It never sees the certificate, an Apple credential or the
source repository. Its OIDC token can only vouch for this workflow; it cannot
sign or notarize anything.
`scripts/validate-repository.py` rejects a change that gives any other job a non-read
permission, gives this job another permission, or weakens any of the rules above.

What an attestation proves: the file's digest was produced by `notarize.yml` in
`trsdn/macos-notarization-broker` at the recorded broker commit. What it does not prove:
which source commit was built. That is recorded in `provenance.json`, which is data
attached to the release, not a signed statement. The attestation is fail-closed: if the
`attest` job fails, the run fails and `request.sh` has nothing to publish. The apps'
`GitHubAttestationPolicy` stays unused, as explained under the AppUpdater notes.

## Tag and artifact integrity

- Tags are dereferenced to a full commit SHA before the build starts.
- Annotated tags are recursively resolved with a bounded depth.
- The external checkout fetches the recorded SHA, never the tag.
- The tag is resolved again immediately before privileged work and the run
  fails if it moved.
- Artifact handoff addresses artifacts by their immutable numeric artifact ID
  (`artifact-ids`), never by name, so a later upload cannot shadow the bytes a
  downstream job consumes.
- Preflight records archive, tree, executable, nested executable, source, and
  profile digests.
- The privileged job repeats archive and tree validation before importing the
  certificate, and re-verifies every digest the preflight manifest recorded.
- Final provenance records the source commit and release-file SHA-256 values.
- An artifact declared with `copy_of` is copied from the already verified
  original inside the signing job, and the copy's digest is checked against the
  original's before provenance records it. No second disk image is built or
  notarized.
- `request.sh --publish` runs on the operator's machine with the operator's
  `gh` credentials, after digest verification. It uploads only the files named
  in `provenance.json`, plus the provenance and preflight manifest. The
  workflow's permissions are unchanged: it still cannot write to any source
  repository.

## Profile review requirements

### Private source repositories

The public broker does not support private source checkout. Profiles declare
`source_visibility: "private"` to block the source-checkout pipeline;
resolve and build reject these profiles before processing source. Resolution
also rejects repositories reported as private by GitHub, regardless of a
profile's declared visibility. Supplying a private-repository PAT is not an
approved workaround: source-controlled manifests, compiler diagnostics, and
untrusted build output can disclose private code in public logs or artifacts.
Private applications use the separate encrypted local handoff described below,
which preserves signing approval and fresh-runner preflight without ever
checking out their source.

Subvocal's two profiles intentionally omit the restricted shared-keychain
entitlement and any provisioning profile. Their independent preflight rejects
the Info.plist capability marker that would advertise protected artifacts.
The broker uses its own microphone-only entitlements, never source entitlements.
The three exact resource bundle declarations authorize data only; symlinks,
additional nested bundles, executable resources, and Mach-O resources retain
the existing rejection rules.

The `openlens` profile declares one resource bundle,
`Contents/Resources/AppUpdater_AppUpdater.bundle`, which holds AppUpdater's
Sigstore trust roots. It is path-only because Xcode generates the bundle's
`Contents/Info.plist`, so its bytes change with the toolchain; the same data-only
rules apply. The `openlens-xcode` adapter replaces the source's
`Package.resolved` with the reviewed `locks/openlens-Package.resolved` and builds
with `-onlyUsePackageVersionsFromResolvedFile`.

The `opendefendrwatchr`, `openzombr` and `openzonr` profiles share the
`assemble_menu_bar_swiftpm` build step. All three link AppUpdater, so the build
step:

- requires the source `Package.resolved` to equal the reviewed lock in
  `locks/`, both before and after compilation;
- builds with `--only-use-versions-from-resolved-file`;
- copies only the declared `AppUpdater_AppUpdater.bundle`, a flat,
  data-only SwiftPM bundle;
- refuses an Info.plist whose bundle identifier differs from the profile's, or
  that lacks `LSUIElement`;
- copies the source-committed icon a profile names in the optional `app_icon`
  field, and nothing when a profile omits it.

`app_icon` is a declarative, repository-relative path to one `.icns` file in the
source checkout — data, never code, and never a glob, a directory or a hook. A
SwiftPM build puts no icon in the bundle it assembles, so a source `Info.plist`
declaring `CFBundleIconFile` would otherwise ship a release with a generic icon.
The field is optional and changes nothing for a profile that omits it. When a
profile declares one, the build job copies the file into `Contents/Resources`
before the secretless preflight runs, so the icon is subject to the same walk as
every other resource: a symlink, an executable bit, a Mach-O or an undeclared
nested bundle is still rejected there. The declaration is checked on top of that,
fail-closed, at profile load and again immediately before the copy: the path must
be relative and free of `..`, `.` and bundle suffixes; it must resolve inside the
source checkout, so a symlinked parent directory cannot redirect it; it must not
itself be a symlink, which is checked before resolution rather than after; it
must be a regular file, not a directory or a device; it must begin with the
`icns` magic rather than merely end in `.icns`; it must be at most 5 MiB; and its
file name must equal what the assembled `Info.plist` declares in
`CFBundleIconFile`, with or without the extension, so an icon that would be
shipped and never shown fails the build instead. Only `openzonr` declares one.

All three profiles use empty broker-owned entitlements. `openzonr` needs none
either: OpenZonr drives other windows through the Accessibility API, which macOS
gates with a TCC grant the user gives the signed bundle, not with an entitlement.
Its SwiftPM product is `OpenZonrApp` while its bundle is `OpenZonr.app`, so the
adapter reads `Sources/OpenZonrApp/Info.plist` and names the Mach-O
`OpenZonrApp`; the shared build step already derives both from the profile's
`executable`, so no adapter change was needed. Its `Info.plist` does declare
`CFBundleIconFile`, so the profile also declares
`app_icon: "Resources/AppIcon.icns"` and the shared build step copies that file
into `Contents/Resources`; its two siblings declare no icon and ship none. Like
`openswitchr`, `openzonr`
publishes `OpenZonr-{version}.dmg` as a `copy_of` the notarized DMG, because
AppUpdater accepts only an asset named exactly `<repository>-<semver>.dmg`. No
`GitHubAttestationPolicy` applies, as for the other AppUpdater apps.

The `openpromptr` profile also links AppUpdater but is not a menu-bar app —
it is a regular windowed app whose `Info.plist` lives at `Config/Info.plist`
rather than `Sources/<product>/Info.plist` — so it gets its own
`assemble_openpromptr` build step rather than reusing
`assemble_menu_bar_swiftpm`. It applies the same lock verification (before
and after compilation) and the same data-only `AppUpdater_AppUpdater.bundle`
copy, but does not require `LSUIElement`, and additionally copies the
source-committed `Resources/AppIcon.icns` into the built bundle, since this
adapter (like `assemble_openwritr`) assembles the tree itself rather than
inheriting one an Xcode build already produced.

The `openswitchr` profile links AppUpdater and ships localized strings, so its
`assemble_openswitchr` build step:

- requires the source `Package.resolved` to equal the reviewed
  `locks/openswitchr-Package.resolved`, both before and after compilation, and
  builds with `--only-use-versions-from-resolved-file`;
- copies only the declared, data-only `AppUpdater_AppUpdater.bundle`;
- copies the `*.lproj` directories out of OpenSwitchr's own SwiftPM resource
  bundles into `Contents/Resources`, and does **not** ship those bundles: the app
  resolves strings against its main bundle, and an undeclared nested bundle is
  refused. A resource bundle is laid out flat or under `Contents/Resources`
  depending on the SwiftPM build system, so every `*.lproj` beneath it is found;
  a link or special file inside one is refused rather than followed. The two
  modules use different string table names, so their directories merge;
- bundles the source's `THIRD_PARTY_NOTICES.txt` and `LICENSE`, because
  AppUpdater's dependency (Version, Apache-2.0) asks for its license to travel.

The profile also publishes `OpenSwitchr-{version}.dmg` as a `copy_of` the notarized
DMG: AppUpdater accepts only an asset named exactly `<repository>-<semver>.dmg`.
No `GitHubAttestationPolicy` applies, as for the other AppUpdater apps. The
broker-owned entitlements are unchanged: `com.apple.security.automation.apple-events`
only. AppUpdater's download and install need no entitlement, since the app is not
sandboxed.

The `openconnct` profile builds AppUpdater from the source's `Update/` SwiftPM
package through the committed Makefile. Before `make` runs, the build step:

- requires `Update/Package.resolved` to equal `locks/openconnct-Package.resolved`;
- resolves the packages with `--only-use-versions-from-resolved-file`, so the
  Makefile's `swift build` uses exactly those checkouts.

It compares the lock again after the build. AppUpdater is linked in as object
files, so the app contains no nested resource bundle.

The `openlabelr` profile is the one Rust application. Its `openlabelr-cargo`
adapter never runs the source repository's packaging script; it drives cargo
the way the SwiftPM adapters drive `swift build`:

- requires the source `Cargo.lock` to equal `locks/openlabelr-Cargo.lock` byte
  for byte, both before and after compilation;
- downloads with `cargo fetch --locked`, so only the crates that lock names are
  fetched, each verified by cargo against the checksum the lock records;
- compiles with `cargo build --release --locked --offline` into a directory
  outside the checkout, so the compilation can neither change the lock nor
  fetch anything further.

cargo and rustc are the ones preinstalled on the runner image; the adapter
installs no toolchain. As with every source build, crate build scripts and
procedural macros of the locked dependencies execute in the `build` job, which
is why that job holds no secrets; a lock change is therefore a reviewed change
here.

The bundle is assembled by the broker from the source's `assets/Info.plist`
(identifier checked against the profile; version, executable, display name and
minimum system written by the broker) and the declared icon. Two command-line
helpers are compiled with `swiftc` from one source file each and declared as
`nested_executables` beside the main executable: a PDF page renderer targeting
the profile's minimum system, and an Apple Intelligence client targeting
macOS 26, the first release with `FoundationModels`. The profile pins Xcode 26
for them, and the build fails unless the Apple helper links `FoundationModels`.
Both helpers are started only by the app, carry empty broker-owned
entitlements, and are neither launchd jobs nor bundles. The app is not
sandboxed and its own entitlements are empty as well.

OpenLabelr's updater looks for `OpenLabelr-v{version}-macOS-arm64.dmg`, then
`OpenLabelr-{version}.dmg`, so the profile publishes the second as a `copy_of`
the notarized DMG. Before installing, the app itself requires the Developer ID
team and the bundle identifier by code requirement.

InstrumentWorkshopKit 1.5.1 is pinned at
`9f58bdba169bc0013dd8b9ec80b85f65325ac678`, preserving the other dependency pins.
Its resource declaration additionally uses `files`, a non-empty map of exact
bundle-relative file paths to SHA-256 digests. Preflight requires those regular
non-executable files and only their parent directories; it rejects extra entries,
including `Info.plist`, rather than inventing metadata for a data-only SwiftPM
bundle. `required_resources` separately pins the exact app-relative license path
and digest under `Contents/Resources`. These declarations confer no permission to
execute or sign nested code. The existing full-tree digest also binds these bytes
through repeated pre-signing validation and artifact verification. Existing
resource declarations without `files` retain their prior behavior.

### Encrypted owner-attested handoff

`notarize-local.yml` accepts only the two reviewed Subvocal profiles, manual
dispatch by the immutable owner ID on upstream `main`, and a first run attempt.
Its eight inputs bind the tag, commit and tag-object identities, unsigned
archive digest, request nonce, and local return recipient. It is not an
arbitrary URL or repository fetch API. Static policy requires exactly two jobs:

1. Independent preflight, with read-only permissions, no environment and no
   configured secrets. Its fresh age identity exists only on that runner.
2. Protected signing, with read-only permissions and `macos-signing` approval.
   Only its decryption/revalidation step receives `LOCAL_HANDOFF_AGE_IDENTITY`;
   only the subsequent signing step receives the five Apple credentials.

The owner's local helper verifies the exact workflow run, owner, attempt,
broker commit, profile/configuration digests and request before encrypting to
the preflight challenge. Transport is a ciphertext-only asset on the fixed
broker `local-handoffs` release, uploaded by the owner. Preflight resolves its
numeric asset ID, verifies the owner, size and GitHub asset digest, authenticates
age decryption and checks the originally committed plaintext SHA-256. It never
executes app code. The existing archive and bundle policy remains unchanged.

Preflight's validated archive, manifest and request binding travel together in
an encrypted, bounded envelope. Signing receives the exact immutable workflow
artifact ID and ciphertext/tree digests through job outputs, authenticates
decryption, verifies the entire request binding, and repeats normal preflight
before any certificate import. Only approved broker code runs in either job.
The signing recipient is review-controlled; the corresponding private identity
is environment-only. Age release binaries are pinned by version and SHA-256.

The signed outputs and provenance are encrypted back to the request's local
recipient. The exact receive allowlist includes `attestation-subjects.sha256`,
whose contents must match the verified artifact hashes and the profile's
reviewed attestation flags. This checksum metadata is not itself a GitHub
attestation. Unrelated extra files remain rejected.
No decrypted artifact, provisioning material, plaintext diagnostics,
source or local `gh` token is stored in public artifacts/releases/logs. The
remote wrapper suppresses Python and subprocess diagnostics at the file
descriptor boundary; public messages are fixed status strings. The workflow
uploads only three exact paths: public challenge JSON, validated ciphertext,
and result ciphertext. Cleanup removes private runner state on success/failure.
Encryption leaks ciphertext size and request timing, not content.

This path deliberately uses **owner-attested local-build provenance**, not
independent source-build provenance. The helper checks the private source tag
before dispatch, again before upload, and before accepting results; the broker
does not query that private repository or claim that it compiled the source.
Approval authorizes the immutable submitted bytes for the attested source.
Moving a private tag after these checks remains detectable locally but is not
visible to the public runner. Never silently replace this label with the public
source workflow's provenance claim.

Profiles may contain only declarative repository, bundle, validation, signing,
and output policy. Do not add:

- shell fragments;
- arbitrary hooks;
- source-controlled entitlement files;
- secret names;
- credentials of any kind; or
- nested executable code that is not named exactly, path by path.

The Apple Team ID is deliberately not in that list. See
[Apple Team ID as declarative policy](#apple-team-id-as-declarative-policy).

All profiles reject symlinks, executable resources, provisioning profiles, and
pre-existing identity-backed signatures. Nested bundles — `.app`, `.appex`,
`.bundle`, `.driver`, `.framework`, `.systemextension`, `.xpc` — are rejected for
every profile, with one reviewed exception: a profile may pin exactly one
embeddable bundle through a `plugin_bundle` declaration, allowed by its exact
declared path. Only two kinds are pinnable, and the suffix and the package type
are pinned to each other: a `.driver` CoreAudio plug-in must declare `BNDL`, and
a `.systemextension` must declare `SYSX`. `.app` and `.framework` remain
unpinnable. Undeclared nested Mach-O code and undeclared executable files are
rejected for every profile.

## Nested executable code

A profile may ship a second executable, such as a privileged launch daemon
helper, a CoreAudio HAL plug-in, or a System Extension, only when a reviewed
profile names it exactly.
There are no globs, no directories, and no "allow anything under this path"
escape. The invariant is unchanged: the privileged job only ever signs bytes
that a secretless job already described.

Each entry in `nested_executables` declares:

- `path` — an exact bundle-relative path under `Contents/`;
- `identifier` — the code signing identifier for that executable;
- `entitlements` — a broker-owned entitlements plist;
- `embedded_info_plist` — optional exact expectations checked against the
  `__TEXT,__info_plist` section of the built binary;
- `launch_daemon` — the optional bundled job to pin; and
- `plugin_bundle` — the optional embeddable bundle to pin. It names the bundle's
  exact path, code signing identifier, and `CFBundlePackageType`, and is
  mutually exclusive with `launch_daemon`: a HAL plug-in is loaded by
  `coreaudiod` and a System Extension by `sysextd`, neither is registered with
  launchd. Such a bundle carries its identity in its bundle
  `Contents/Info.plist` rather than a `__TEXT,__info_plist` section, so the
  preflight pins that plist instead.

The secretless preflight then:

- validates every declared executable exactly as it validates the main one:
  regular file, not a symlink, Mach-O, expected architectures;
- records a SHA-256 for each entry in the preflight manifest;
- still fails on any Mach-O or executable file that is not declared;
- pins a declared launch daemon by `Label` and `BundleProgram`, requires the
  program to be the declared nested executable, and rejects `Program` and
  `ProgramArguments` because both can point outside the bundle;
- pins a declared `plugin_bundle` by re-reading its `Contents/Info.plist` and
  requiring `CFBundleIdentifier`, `CFBundlePackageType`, and `CFBundleExecutable`
  to match the profile, and requiring the declared package type to be the one
  that belongs to the declared suffix, then records that plist's SHA-256; the
  bundle directory is allowed through the nested-bundle check only at its exact
  declared path, so a miscased or undeclared `.driver` or `.systemextension` is
  still rejected; and
- allowlists the launchd job directories by exact path. A job plist is neither
  Mach-O nor executable, so the checks above cannot see it. Any file or
  directory under `Contents/Library/LaunchDaemons` or
  `Contents/Library/LaunchAgents` that is not the declared `launch_daemon`
  path is rejected. Without this, a bundle could ship a second, unreviewed job
  definition next to the pinned one and register it at runtime, and every
  digest would still agree because the file was described but never policed.

Directory matching is case-insensitive because macOS filesystems are, so
`Contents/Library/launchdaemons` names the same directory on the user's machine
and cannot be used to slip past the allowlist. The comparison uses `casefold()`
rather than `lower()` because APFS applies full Unicode case folding: `lower()`
leaves `U+017F LATIN SMALL LETTER LONG S` unchanged, so `LaunchAgentſ` would
evade a `lower()`-based test while still resolving to `LaunchAgents` at runtime.
The comparison against a declared path stays exactly case-sensitive, so a bundle
whose spelling differs from its profile is rejected rather than silently
accepted. The same folding applies to the nested-bundle suffix check.

The privileged job re-verifies every recorded digest before importing the
certificate, signs inside-out — each nested executable first, then the enclosing
app — verifies each signature against its declared identifier and entitlements,
and re-verifies the whole payload after stapling and inside every repackaged
artifact.

## Apple Team ID as declarative policy

A helper that embeds a client code requirement needs the Team ID while it
compiles, which is before any secret exists in the pipeline. The broker resolves
this without moving a secret across the boundary: `team_id` is a declarative
profile field that the build adapter passes to `xcodebuild` as
`DEVELOPMENT_TEAM`.

A Team ID is not a credential. It is printed by `codesign -dv` on any signed
artifact and is embedded in every notarized binary. The certificate, Apple ID,
and app-specific password stay in the `macos-signing` environment and remain
unreachable from the build and preflight jobs;
`scripts/validate-repository.py` fails if either job references
`APPLE_TEAM_ID`.

Two checks keep the declared value honest:

- the privileged job refuses to sign when `team_id` does not equal
  `APPLE_TEAM_ID`; and
- when a profile declares an `embedded_info_plist` expectation containing a
  `{team_id}` placeholder, the secretless preflight also compares the declared
  Team ID against the value the build actually embedded in that nested binary,
  so a helper compiled with an empty or wrong team cannot reach the signing job.

The second check is opt-in policy: `embedded_info_plist` is an optional field,
so a profile that omits it gets no embedded-team comparison. A profile that
ships a nested executable embedding a client code requirement must declare the
expectation, otherwise only the first check applies.

## Residual risks

- GitHub-hosted runner images and Apple/GitHub services remain trusted
  dependencies.
- Compiler or parser vulnerabilities could affect a secretless preflight or
  privileged signing runner. Sanitization and fresh-runner boundaries reduce
  but do not eliminate this risk.
- md2loop uses a broker-owned `Package.resolved` because its tagged source did
  not contain one. Future dependency changes require a reviewed lock update.
- OpenWritr uses its source-committed dependency lock. Ptions+ currently has
  no external package resolution in its release builds. OpenPromptr (formerly
  Teleprompter Mirror) gained one when it started linking AppUpdater; see the
  `openpromptr` paragraph above.
- Structural validation does not prove that application behavior is benign. A
  declared nested executable is validated and pinned, not vetted; a privileged
  helper still runs source-repository logic with the privileges its bundled
  launch daemon requests.
- Apple credentials must still be rotated if the environment, certificate, or
  maintainer account is compromised.

## Dependency updates

Actions are pinned to full commit SHAs and updated weekly through Dependabot
(`.github/dependabot.yml`), reviewed like any other change. Broker-owned build
locks under `profiles/locks/` change only through a manual, reviewed pull
request. Dependabot alerts and Dependabot security updates are enabled. The full
process, including what must never be loosened, is documented in
[CONTRIBUTING.md](CONTRIBUTING.md#dependency-update-process).

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub Security Advisories:
[Report a vulnerability](https://github.com/trsdn/macos-notarization-broker/security/advisories/new).

Do not open a public issue, and do not include Apple credentials, certificates,
or private workflow logs in any report. Expect an initial response within seven
days. Please allow a fix to ship before public disclosure.
