# Validation and release process

The primary validation/release workflows are `.github/workflows/quality-security.yml`
and `.github/workflows/release.yml`. Quality covers PR/main validation, weekly
source validation and daily monitoring of the independently pinned published
image. Release covers tag-driven qualification/publication and explicit manual
verification or recovery. Their triggers, jobs, permissions and approval gates
are unchanged by historical endpoint retirement. The event-only
`.github/workflows/security-maintenance.yml` adds a read-only maintenance planner
and a separate PR-only writer; it is not a release entry point.

## Automated runtime maintenance proposals - activated writer

SM-03 reuses daily published-image monitoring and the SM-02 metadata utility.
After a completed scheduled quality run, the follow-up checks that the run is
from this repository's main branch and approved quality workflow. It authenticates
the exact retained monitoring artifact ID/digest and native ZIP layout; validates
source/tree/run/attempt, published image identity, fresh scanner/database evidence
and actual job/step outcomes; and processes only structured runtime findings.
Weekly runs without a monitoring artifact are ignored. PR/fork runs cannot enter.
Descriptions, advisory prose and artifact contents are never executed.

The planner checks out current main, requires successful main source CI and
rejects a main revision change. The monitor source must be its ancestor, and its
published target must still match the reviewed monitoring pin. Only a fresh
VULNERABILITY_POLICY outcome can propose dependency changes; scanner, secret,
infrastructure or malformed evidence does not become a dependency PR.

Standard Skopeo/Docker inspection resolves only official Nginx on the reviewed
minor track. It verifies the immutable index/amd64 manifest/config through raw
digest checks and Docker pulls. Restricted, read-only containers query the stock
Alpine release/repositories, installed packages and `apk policy`; APK's existing
keys authenticate repository indexes. Only the same Alpine branch, existing
package set and existing official main/community repositories are eligible.
Available compatible fixes raise necessary floors and use SM-02 for exact
candidate metadata/tests. All blocking findings must have suitable fixes.
Unsupported versions, track/distribution changes, unavailable fixes and an open
Dependabot Nginx proposal require owner review in issue #37.

The existing quality job runs a **read-only upstream probe** of the reviewed
pinned base and signed package availability in ordinary CI. It does not require
an unrelated future upstream track/distribution change to be accepted.
It neither edits dependencies nor opens a PR, and is distinct from live writer
activation. Hosted checks read platform/floors directly from the reviewed SM-02
record, preserving exact digests and Alpine version comparison. Generated
maintenance candidates cannot edit `.github/` or require workflow-write tokens.

The separate writer is eligible only after successful read-only planning for a
scheduled main run from this repository. It reauthenticates its same-run plan and current main,
rechecks original monitor age and database freshness after queueing, recomputes an
allowlisted candidate/hash inventory, reserves the attempt in one bot
comment on issue #37, and uses standard GitHub Git/PR APIs. It never runs candidate
code. One concurrency lane and branch `automation/runtime-security-maintenance`
prevent competing writers. Updates are fast-forward only; human branch changes
stop automation. Identical findings/upstream/relevant-source fingerprints do not
create repeat PRs or retry failed attempts. New fix/advisory/source inputs are
reconsidered; polling for changed upstream availability continues. An owner can
authorize a retry by removing the bot state comment after investigating failure.
No suitable fix updates the same tracking comment, not one issue per occurrence.

The repository allows Actions to create PRs while its default workflow permissions
remain read-only. Only this writer requests contents/issues/PR write; planning is
read-only, and no maintenance job has packages write, admin permissions or a
publication environment. GitHub's repository setting combines PR creation and
approval capability; it is not a create-only permission. The reviewed workflows
contain no PR-approval or merge operation, and regression tests prohibit those
paths. No additional credentials, GitHub App or PAT are required or provisioned.
With GITHUB_TOKEN, generated PR workflows enter GitHub's normal approval-required
state: an owner must approve those workflows, then all existing required checks
run. Use the generated PR banner **Approve workflows to run** only after checking
its source and bounded maintenance diff. This approves CI execution, not a PR
review, merge or release. No automatic approval or permission/protection override
is performed. See
[GitHub token event behavior](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow).

To stop future maintenance writes, an owner can use Actions → Runtime security
maintenance proposals → Disable workflow, then cancel any queued/running instance.
Daily published-image monitoring remains in the separate quality workflow. Inspect
issue #37 and any existing automation branch/PR: disabling does not undo completed
writes. For a durable code stop, submit a normal PR restoring `false &&` at the
start of `jobs.propose.if`; retain all other conditions and permissions. Re-enable
only after owner review. Update the regression's `writerEnabled` expected state
to false for that disable PR, preserving all negative-trigger, permission and
no-approval/merge checks. These are operator instructions, not automatic actions.

Controlled validation after the activation PR is approved and merged:

1. Reuse this PR's synthetic/failure/race/no-op tests and hosted read-only OCI/APK
   probe results. Verify automatic main CI and that push/PR-origin follow-ups skip
   both maintenance jobs. Do not dispatch a separate qualification.
2. Observe the next natural daily monitor and its authenticated follow-up. A
   healthy scan must produce no branch, PR or issue-state write. Unsupported or
   unavailable fixes and Dependabot overlap must report owner-review state only.
3. Complete live PR creation can be accepted only when natural monitoring finds
   a genuine actionable vulnerability with a supported available fix and no
   conflicting proposal. Do not fabricate findings, alter published images or
   create a release merely to exercise this path. Until then mark that path
   unobserved, not passed or fully operational.
4. For that real proposal, verify one branch/PR, the exact allowed diff and source,
   preserved compiler/security controls, and normal required CI. Approve workflow
   execution if GitHub requests it; inspect failures without an unchanged rerun.
   A repeated unchanged tuple must not create another commit or PR. Owner review,
   normal merge and protected publication remain separate decisions.

Version assignment, normal protected merge, release qualification and owner
publication approval remain separate. SM-03 never tags, publishes images, merges
PRs, changes policy/protections or performs a deployment. SM-04 onward is not
implemented by this change.

## Deterministic dependency metadata updates

Use the reviewed Node/npm toolchain and a full Git source checkout. Run the
offline utility **before committing** dependency changes, with the reviewed
starting commit at HEAD. It reads one fixed HEAD revision, never a supplied
artifact, arbitrary revision, network service or registry credential.

```sh
node scripts/sync-dependencies.mjs check
node scripts/sync-dependencies.mjs write
node scripts/sync-dependencies.mjs check
git diff --check
git diff
```

`check` exits 1 for inconsistent derived metadata. `write` plans and validates
all managed inputs before writing; repeat execution is a no-op. JSON diagnostics
contain fixed classifications and allowlisted paths, not input snippets. A no-op
means no managed metadata needs writing, not that the entire checkout is clean.
Inspect the diff after any I/O failure before retrying.

Authoritative inputs are:

- `package.json` for the application version and direct npm dependencies, and
  the standard npm-generated `package-lock.json` for resolved dependency identity.
- `scripts/dependency-metadata.json` for the reviewed stable Nginx image/index,
  Linux/amd64 platform digest, exact base environment and existing package floors.
- The reviewed HEAD compiler catalog/verifier and compiler lock entries for
  already approved compiler artifacts. These are trust inputs, not generated
  dependency approval.

For a reviewed noncompiler npm update, use the standard package manager first
(for example `npm install --save-dev --save-exact playwright@<reviewed-version>
--ignore-scripts` as one command), then run the utility before committing. It
rejects uncoordinated locks and rebinds only the project/lock hashes and catalog
pin when the complete approved compiler records and lock entries are unchanged.
The redundant Playwright version literal is no longer a second compiler policy;
its exact project/lock bytes remain authenticated. Actual compiler bytes must
still pass `verify-compiler.mjs`. A compiler dependency/artifact, verifier logic,
dependency-set or unrelated project-policy change requires separate review;
this utility does not qualify it. Existing bot commits with stale catalog
bindings must first be reviewed against a valid starting source, not used as
their own trusted baseline.

For a future reviewed runtime patch, edit the runtime metadata record with
independently verified official image/platform identities and required floors,
then synchronize. The current stable Nginx minor track, package set, PATH and
environment keys are preserved; downgrade or unsupported-format inputs fail
closed. The utility coordinates Dockerfile pins/floors/environment, exact
candidate validation, named current-candidate test snapshots and hosted package
checks. Historical image fixtures are outside those derived sections. Base
availability, actual installed packages, signatures, vulnerability results and
compatibility still require normal CI; metadata is not image qualification.

Application version synchronization updates the lock roots, OCI label, displayed
version, standalone local build label and source-only rename guidance. Published
README/installation pins, release notes and monitoring identity are intentionally
unchanged until successful publication synchronization. Builder-image and hosted
Node/tool pins retain their distinct roles; upgrades are not silently coupled.
No version, dependency, scanner or security threshold changes are made merely by
adding this utility. No automatic maintenance PR, merge or publication is added.

## Historical v1.2.7 publication record

Published v1.2.7 source tag resolves to `736fa1190a8e2af6ba0f961d23308d95189164fd`
(tree `5416223e9b802250e5a4a3ec1e763152744a3d0f`).
[Release run 50351850112, attempt 1](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/50351850112)
passed qualification, owner-approved protected authentication/revalidation,
immutable publication, latest advancement and separate anonymous Docker Engine
version/digest/latest pulls. Both `:1.2.7` and `:latest` select
`sha256:242163c857334de347629dd660c4d20d0776e4d9b19db274a8407e6ad7a91b6f`.
Qualified artifact 17251551385 was promoted without rebuilding. Publication and
consumer artifacts are 17252235642 and 17250414434. Later documentation/monitoring
main commits do not change this image's source commit.

The runtime contains nginx 1.30.9-r1, busybox/busybox-binsh/ssl_client 1.37.0-r35
and libcrypto3/libssl3/openssl 3.5.10-r0. Qualification reported zero runtime
vulnerabilities and zero secrets; the builder passed the unchanged advisory
policy. These are dated results, not a permanent vulnerability-free guarantee.
The cross-version publication validator correction is verified: authenticated
historical images retain identity/common hardening checks without inheriting the
candidate's exact dependency environment. Strict candidate checks remain enforced.
v1.2.6 was qualified but not published; preserve its source tag and failed run
50344445806, with no retroactive image publication. Consumer verification does not
establish application startup, deployment acceptance or deferred-ledger disposition.

## Historical v1.2.5 security maintenance release

Published v1.2.5 source tag resolves to `3ecffee2c85e5bf88b4cfb63921e75d52771d4ca`
(tree `58ea8767b7508bd8d5594529df918bc8d1d7bd1f`).
[Release run 46999352146, attempt 1](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/46999352146)
passed genuine qualification, owner-approved protected revalidation, immutable
publication, guarded latest advancement and separate anonymous Engine pulls.
At that publication, both `:1.2.5` and `:latest` selected `sha256:0696f6cb65509208c4ce4af82bba0aabe9b535ebd1dc171cf4ca1e3e46494aed`.
The immutable `:1.2.5` digest remains unchanged; `:latest` now follows v1.2.7.
Qualified artifact 15668753693 was promoted without rebuilding. Publication and
consumer artifacts are 15670291152 and 15671055527. Later metadata/documentation
main commits do not change this image's source commit.

Trivy ran during qualification; the protected job authenticated its exact scan
reports, security policy and freshness after approval and immediately before
writes. It did not run Trivy a second time. The supplementary Codex pre-approval
preflight was not completed because owner approval preceded Codex resumption;
mandatory protected checks passed without bypass. Exact approval-click time is
unavailable. Qualification and consumer pulls do not establish deployment or
startup acceptance, or formally dispose deferred requirements.

## SM-04 ordinary publication path

The closed v1.2.4 bootstrap is no longer an executable operation. Manual release
inputs are only `verify` (read-only main) and `release` (exact version-tag
recovery after separate authorization). Tag pushes retain the same release path.
There is no supported main-branch alias-only publisher. Historical bootstrap
source and tests remain in Git history; external incident and acceptance records
are preserved. The fixed v1.2.4 provenance anchor remains read-only, so authenticating
an older legitimate latest image does not confer renewed promotion eligibility.

| Retired responsibility | Maintained mechanism and guarantee | Regression coverage |
| --- | --- | --- |
| Separate bootstrap resolver, downloader and sealing commands | Existing combined resolver, authenticated runtime/builder/browser archives and release receipt | Source/run/attempt/artifact/checksum/ZIP, substituted archive, expired evidence and non-promotable receipt tests |
| Alternate runtime-only bootstrap security path | Both ordinary runtime and builder reports remain mandatory; policies unchanged | Release shell ordering, security binding and scanner failure tests |
| Alias-only coordinator branch | Immutable version collision check, version-first publication, then ordered latest advancement | Owner/freshness rejection, digest preservation, concurrency, partial failure and historical latest tests |

Skopeo remains the standard `copy --all --preserve-digests` promotion tool. The
small registry metadata reader remains because it authenticates raw index,
manifest and config bytes without downloading or transforming the image graph.
GitHub artifact retrieval still checks the API artifact ID/digest and validates
ZIP semantics before extraction. Replacing those checks with a warning-only
checksum or extraction-first download would weaken the current boundary.
Retained OCI-to-Docker scan conversions remain necessary for the existing
configuration-secret scanner; no transformation or image rebuild was added.

Post-approval revalidation remains immediately before registry access and again
before each write. The 24-hour qualification and one-hour database limits,
protected owner approval, strict candidate versus historical-image validation,
consumer pulls and partial-publication diagnostics remain mandatory. A partial
publication is not permission to rerun or overwrite a version; review registry
state and the recorded outcome before separately authorizing recovery.

Publication environment eligibility remains exact-version-tag only. A future
`v*` environment tag pattern could remove per-version administration, but it is
not a stable-SemVer validator or a tag-creation restriction. Any such change
requires separate review of protected tag creation and the source/tag validators,
while retaining the required owner reviewer. SM-04 changes no environment rule.

SM-05 implements the post-consumer synchronization path below. Its reviewed
writer activation becomes effective only after protected main integration; CI
does not establish live synchronization acceptance.

## SM-05 automated post-publication synchronization

The existing release workflow adds `synchronization-plan` after successful
anonymous consumers. It checks out reviewed current main, requires its successful
source CI and authenticates the exact original release run/attempt, successful
resolve/qualification/protected publication/consumer jobs, source tag and tree,
publication and consumer artifact IDs/digests, native ZIP entries and checksums.
It binds the sealed OCI index to anonymous consumer configuration identity and
registry index/platform/config bytes. PR and verification artifacts never qualify.
Historical v1.2.6's failed publication cannot authorize synchronization.

The separate `synchronization-write` job is eligible only after a successful
authenticated synchronization plan. Activation requires no settings or new
credentials. It uses only
contents/write, pull-requests/write and actions/read, with no packages authority,
publication environment, approval or merge operation. Both jobs execute main code,
not code from the release candidate or generated branch. The writer authenticates
its same-run plan artifact and independently recomputes it before writes.

After activation, standard `gh release create --verify-tag` uses the existing tag,
deterministic factual notes and a link to that exact tag's version-specific notes.
It never uploads new release assets. Matching existing published releases are
preserved; mismatched source/digest/title/tag, drafts and prereleases stop for
review. Latest designation follows authenticated successful publication order,
never mutable Docker latest alone. Older retries cannot downgrade newer metadata.

One normal per-version `automation/release-synchronization-vX.Y.Z` PR updates only
README.md, INSTALLATION.md, RELEASE-NOTES.md, docs/RELEASING.md and the full reviewed
.github/published-image.json tuple. Historical notes are retained beneath an
explicit current-publication summary. No dependency or application version is
changed by synchronization; SM-02 remains the dependency/source-version updater.
Existing matching PRs/branches are reused; unexpected files, human changes or
conflicting state stop safely. Git API commits use fast-forward updates only.
Owner workflow-execution approval may be required for GITHUB_TOKEN-created PRs;
use GitHub's Approve workflows to run action, then require both normal checks and
normal protected merge. No auto-approval or auto-merge is included.

The workflow's existing publication concurrency lane serializes synchronization
and recovery too. After a partial Release/PR failure, dispatch the same release
workflow **on main**, operation `synchronize`, `synchronization_run_id` set to the
original publication run. `quality_run_id` is unnecessary for synchronization;
it remains mandatory in code for manual verify/release operations. This route
skips qualification, protected publication and consumers, using retained successful
original evidence without renewing promotion freshness or owner approval. It
cannot rebuild, republish, move a tag or substitute artifacts. Missing/expired
artifacts stop recovery; preserve the image and use owner-reviewed metadata
reconciliation rather than rerunning publication. Existing matching Release and
already-synchronized documents are no-ops. Main movement requires a fresh sync
plan; conflicting/human-edited branches require owner review. A failed sync can
be retried independently and must not be reported as publication failure.

Daily monitoring continues scanning the existing immutable reviewed pin until
the synchronization PR merges; its security results are not suppressed. The
maintenance planner and writer independently check newer authenticated successful
publication evidence and suspend obsolete dependency proposals during that gap,
including while consumer acceptance is unresolved. The retained scan/failure and
`PUBLISHED_TARGET_SYNCHRONIZATION_PENDING` reason remain visible. Investigate or
complete the sync PR; do not relax monitoring policy to conceal a failed sync.

End-to-end metadata writes remain unobserved until the next legitimate release.
To disable synchronization, cancel queued/running synchronization jobs and restore
a literal `false &&` gate on `synchronization-write` through a normal protected PR.
For an immediate stop before that PR merges, an owner can temporarily disable the
Release qualification and publication workflow in Actions; this also pauses new
release operations. Re-enable it only after the disabling change is reviewed and
merged. These are operator instructions, not automatic settings changes.

CI uses synthetic
fixtures and existing read-only publication records; no test release is created.
Owners still review/merge maintenance and synchronization PRs, create the normal
source tag, add its exact environment eligibility and approve protected image
publication. Existing security policies, 24-hour/one-hour promotion limits,
registry digests, deployment boundaries and deferred requirements are unchanged.
SM-06 through SM-08 remain pending.

## GitHub Release metadata after successful publication

The v1.2.3/v1.2.4 GitHub Release metadata backfill completed on November 30, 2026;
v1.2.4 was designated GitHub Releases Latest then. The backfill used existing tags and approved notes, with
no new application build, image publication or qualification. Further Release
metadata changes require separate owner authorization.
The v1.2.3 entry must retain its historical anonymous Engine pull as deferred,
not passed; metadata synchronization must not manufacture a release to clear it.

Until the SM-05 writer is explicitly activated, use this manual fallback.
After successful
protected publication and anonymous consumer verification, an authorized maintainer creates the GitHub
Release using the existing exact source tag. Verify its commit and public image
digest, use reviewed version-specific notes, and mark the newest stable version
Latest. Do not create or move tags, attach Actions artifacts as new release assets,
or rerun publication for this metadata step. A metadata failure does not undo
successful image publication; correct only the missing metadata after review.

For the standard CLI, use `gh release create` with `--verify-tag`, `--notes-file`
and explicit `--latest` (or `--latest=false` when backfilling an older release),
without asset arguments. This needs separate authorization and does not replace
the protected publication approval. Confirm the resulting notes, tag and Latest
designation, then synchronize README, installation and release-note status.
GitHub Latest is not the Docker `latest` tag. The protected publisher separately
maintains the Docker alias only for the newest approved stable release, using
the exact qualified digest under the shared publication lane. Version tags stay
immutable. Older/recovery releases cannot downgrade latest. Review version and
alias outcomes separately; partial failures require owner-reviewed recovery,
never an automatic rerun or version overwrite. The initial v1.2.4 latest bootstrap
completed successfully in run 46497591487, attempt 1, on November 30, 2026.
Actual owner approval, fresh post-approval checks, exact-digest latest publication,
anonymous Engine version/digest/latest pulls and strict artifact authentication
passed. Both temporary main policies 68831596 and 68936719 are absent; the four
original exact version-tag allowances and owner protections were restored.
Infrastructure improvement and Docker latest bootstrap are CLOSED. No new
workflow, renewed historical promotion or further bootstrap execution is implied.
At bootstrap closeout, ordinary-release latest advancement remained unexercised.
The accepted v1.2.5 publication now establishes that path. Consumer acceptance
still does not include startup/health or an implicit untagged pull. The original
six-item deferred ledger is retained for separate independent disposition.

## Milestone 2B engineering acceptance â€” complete

Accepted main `52ed2054bfe0618ec7c76ba3e541638300feaceb` has tree
`e25442675684647e251dc2a63fdf12c9bd945ef3`.
[Main quality 45738635825](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45738635825)
and [read-only combined verification 45739286399](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45739286399)
passed on their first attempts. The actual single builder OCI export, authenticated
Skopeo/Docker load, exact configuration bytes, ordered layers and scan-archive
checksum round trip passed; the original configuration mismatch is resolved.
All seven retained artifacts were independently verified. Existing evidence is
preserved; this closeout does not rerun or extend its eligibility.

Runtime vulnerabilities and secrets were zero; unapproved blocking builder
findings were zero. The three exact authorized HIGH builder occurrences remained
visible. Publication and consumer jobs were skipped. The verification receipt and
original quality packets remain non-promotable and cannot publish v1.2.4.

Observed read-only qualification used 95 runner-seconds and 105 elapsed seconds,
compared with the archived 273 and 284 seconds: reductions of 65.2% and 63.0%.
Main quality retained 116,545,978 bytes; verification retained 116,546,361 bytes,
including the authoritative builder OCI. Increased storage is accepted;
optimization is deferred. No publication/consumer performance is claimed.

## Consolidated PR validation

`quality-security.yml` validates PR heads with read-only permissions. Its Linux
job runs application tests, type checks, actual Compose rendering, the dependency
audit and compiler-integrity verification. One BuildKit builder shares its cache
between the builder target and the retained Linux/amd64 runtime OCI output.

The runtime archive is inspected and loaded locally. Scans, image-configuration
secret checks, the SBOM and hardened execution are bound to its immutable image
ID. Runtime package floors, nonroot execution, read-only operation, permissions,
security headers, health and graceful shutdown remain enforced.

The Windows job consumes the Linux job's exact artifact ID and ZIP checksum. It
checks repository/source, workflow/run/attempt, retained file checksums, OCI
identity and extracted asset inventory before running all eight Edge suites.
It tests the archive's assets rather than rebuilding the application. Fork and
Dependabot PRs receive no registry-write privileges or publication secrets.
The artifact reader needs only `contents: read` and `actions: read`.

Quality records and browser results explicitly have `purpose: quality` and
`promotionEligible: false`, including on main. They are not release qualification
artifacts and cannot be supplied to the existing publication workflow.

`quality-security.yml` is the sole automatic PR validation workflow.
Quality and PR evidence remain non-promotable; release-purpose qualification
is performed separately by the combined release workflow.

Security failures retain sanitized reports and stage summaries. Raw secret
matches, snippets and failed-image archives are not uploaded as diagnostics.
Successful image packets and browser results are retained for seven days.

## Active combined release process

The tag-driven [combined release workflow](../.github/workflows/release.yml)
successfully released v1.2.4 in
[run 45944211344, attempt 1](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45944211344).
Source tag `v1.2.4` resolves to `7459eb85141be8f8ac7745fd180ec3a9b71e0e34`
(tree `27d9df1e244f5f25ac37ea25d0602af97f65c4c3`). The qualified and public
OCI index is `sha256:936ad9a0f9221475fb7864823ad349319a05b2f166024b5a36f7ec23f729ff76`.
Actual anonymous Docker tag and digest pulls passed on a separate runner.
Live runtime health/hardening checks are bound main quality evidence; the
consumer job pulls and inspects images without starting a container.

Prepare coordinated metadata through a reviewed PR, then require successful
exact-source main quality. After separate authorization, create the immutable
version tag and authorize only that exact tag in the existing protected
environment without altering any other protections. Its tag push invokes the
combined process below. Review qualification before giving manual owner
approval; after publication, review the separate anonymous consumer result.
Never overwrite an existing source tag or image, including the same digest.

The expected stable release version comes from the exact reviewed source's
package.json, not dispatch inputs, environment variables, artifacts or registry
tags. It must be canonical major.minor.patch without leading zeros, prerelease
or build metadata. The lockfile's two project versions, Docker version label,
visible UI version and standalone local Compose image must agree. The public
Compose default may select that exact version or the literal moving `latest`
channel; it never supplies source-version authority. Missing, duplicate/ambiguous
or inconsistent metadata fails closed.
A future version update remains a reviewed source change, including compiler
catalog package/lock hashes and its verifier hash anchor; compiler payload
integrity requirements remain unchanged. No workflow activation edit is needed.

Generic version coordination does not authorize publication. Create only the
exact vVERSION tag at the approved source, after main CI and eligible retained
quality evidence pass. The owner must independently authorize that exact tag in
the existing protected environment; never use a wildcard or automatically add a
tag. Required owner approval, existing self-review policy and disabled
administrator bypass remain unchanged. Never reuse an existing tag or image.

The resolver and qualifier independently check source metadata and emit matching
version outputs for the job predicate. Outputs alone cannot authorize a registry
write: after owner approval the protected job re-reads authenticated Git source
metadata, verifies the exact tag resolves to that source, reauthenticates source,
workflow, run, attempt, artifacts, receipt and security, then repeats freshness
checks immediately before registry access. Destination image version is read
from validated source; image labels, receipt and anonymous tag/digest pulls must
match it. Publication preserves the qualified OCI digest and rejects collisions.

The original quality evidence has a 24-hour validity limit and promotion DB
freshness remains one hour. Approval does not reset either clock. Missing or
expired evidence requires the existing explicit quality refresh/recovery path;
release execution does not rebuild or repeat already-bound browser tests.

PRs, main pushes and schedules do not invoke the release workflow.

Public source and images, standard Docker/Compose installation and supported
build-from-source guidance remain available in [installation](../INSTALLATION.md).
Running deployments are supported only on private/internal networks or
localhost. Release validation does not authorize deployment.

Manual dispatch defaults to `operation: verify` and requires an exact
`quality_run_id`. Verification is accepted only on main and is structurally
read-only: only `resolve` and `qualify` run. The `publish` job explicitly excludes
verification dispatch, including with inconsistent resolver/qualifier version or publication outputs. Verification cannot
request the protected environment or obtain `packages: write`; its record has
`purpose: verification`, `promotionEligible: false`. Original quality records
always remain unchanged and non-promotable.

Controlled recovery uses the distinct `operation: release` mode from the exact
version tag, with an explicit quality run. It is rejected on main, on any other
tag. It requires the same source, security, freshness and protected owner approval as
a tag push. No dispatch input can change the activation lock or bypass approval.

Successful main push and main manual quality runs retain a separate
`quality-builder-RUN-ATTEMPT` artifact containing the exact scanned builder's
OCI graph, identity and checksum inventory. The existing single main builder
build exports that authoritative OCI directly. Its index, manifests, configuration
and layers are verified before loading it into Docker; the loaded image ID and
DiffIDs must match. The Docker-save scan archive is then derived from that exact
image and verified against the original OCI. The retained OCI is never reconstructed
from a separately serialized Docker image. PRs keep their existing builder-load
path and do not retain a builder archive. This introduces no additional image
build. Transport compression may differ, but configuration bytes and ordered
uncompressed layer identities must match exactly. Only successful
security, hardening and packet validation permit upload. Runtime quality evidence
binds the builder artifact ID, ZIP digest and image identity through
`builder-reference.json`. PRs and Windows do not download the builder archive;
Windows receives only the small reference alongside the runtime packet.
Builder identity failures retain a sanitized stage/category and, for configuration
digest mismatches, only the expected and observed digests. Raw configuration,
labels and environment values are not included in those diagnostics.

For an authorized eligible tag release, the combined path:

1. Resolves the exact version tag/source/tree from reviewed main history. The
   selected quality run must come from this repository and the active reviewed
   quality workflow revision at that source. Source SHA alone is insufficient.
2. Selects evidence automatically from exact-source main push and supported main
   manual-refresh quality executions. Complete, bounded pagination is required.
   The newest original creation timestamp wins, with run ID as the tie-breaker;
   updated/upload times never extend validity. The selected run must authenticate
   and pass all required jobs in its current attempt. Newer failed, expired or
   invalid evidence blocks release without fallback to an older success.
   The latest exact-source main push CI prerequisite remains independently
   required and must succeed, including when a manual refresh supplies evidence.
   Explicit manual release-recovery selection remains available under separate
   authorization and receives the same authentication and freshness checks.
3. Authenticates runtime, builder and browser artifact IDs/checksums and their
   repository, source, workflow, run and attempt bindings. The strict native ZIP
   entry checks run before extraction; retained inventories, OCI blobs, image
   configuration, SBOM, assets, hardened execution evidence and all eight browser
   suite results are revalidated afterward. No artifact-provided code is run.
4. Reuses the bound application/compiler/Compose tests, SBOM and browser results.
   It freshly scans both retained images, including file and configuration
   secrets, using the existing pinned scanner and verified fresh database.
   Exact builder-only dispositions remain unchanged; zero remaining approved
   findings is valid. A separate release-purpose record references the originals.
5. Requests the existing `zevyrn-ghcr-publication` owner approval. Registry-write
   authority exists only in this protected job. Existing exact-tag restrictions,
   self-review rules and disabled administrator bypass must remain unchanged.
6. After approval, authenticates the current release attempt's completed
   read-only jobs, upstream runs/artifacts, tag, archive bytes and security receipt
   again. Qualification expires no later than 24 hours after the reused main
   workflow run was created; neither a rerun nor a new receipt resets that clock. The fresh
   release scanner database must have been downloaded in this release attempt,
   remain valid, and be at most one hour old at promotion.
7. Rejects any existing destination version, even one with the same digest.
   It retains the fixed version publication concurrency lane and copies the
   exact qualified OCI graph using `--all --preserve-digests`. Existing version
   tags and images are never overwritten.
8. Runs anonymous verification on a separate Ubuntu runner without checkout,
   publication credentials or registry login. An empty Docker client configuration
   is used for actual Engine pulls by version tag and exact OCI index, selecting
   linux/amd64. Evidence includes Engine version, commands, exit codes, repository
   digests, image ID/platform and version/source labels.

Publication and consumer verification are separate outcomes. If the push succeeds
but anonymous pulls fail, the release is published with consumer verification
failed; do not republish, overwrite or automatically rerun it.

### Missing or stale evidence and controlled recovery

Main evidence must include the separate authenticated builder OCI retention.
Older packets without it are ineligible. Seven-day artifact retention does not
extend the 24-hour eligibility window.

Missing, expired, ambiguous or mismatched evidence stops execution. Review the
specific source/run/attempt and diagnostics. If the exact approved source is
still main, explicitly dispatch the existing quality workflow on main, then
verify that exact refresh run. Automatic tag selection can use this new main
refresh while preserving the original successful push-CI prerequisite. A rerun
of an expired run retains its original creation timestamp and stays expired.
For an activated, separately authorized
release recovery, dispatch `operation: release` from the unchanged version tag
with that explicit refresh run ID. The preceding quality refresh is deliberate; the
release workflow never silently rebuilds, switches source, selects older runs,
or retries. If main has advanced, stop and review the new source/version rather
than moving a tag. An expired owner wait requires a newly authorized read-only
qualification attempt and fresh approval; there is no bypass or automatic rerun.

### Superseded maintenance workflow retirement

The successful protected v1.2.4 publication and anonymous Engine pulls establish
replacement coverage. Milestone 2D removes only these maintenance entry points:

| Retired path under `.github/workflows/` | Last retained Git blob |
| --- | --- |
| `qualify-maintenance-image.yml` | `3601122058f57fab546f900c99827f1415d12df2` |
| `publish-maintenance-image.yml` | `ef248e5ff8ba1c369f21d83d47d85ee8daf37a14` |

Restoration source commit: `7459eb85141be8f8ac7745fd180ec3a9b71e0e34`.
If separately authorized, restore the files on a feature branch with
`git restore --source=7459eb85141be8f8ac7745fd180ec3a9b71e0e34 -- .github/workflows/qualify-maintenance-image.yml .github/workflows/publish-maintenance-image.yml`.
Restoration requires renewed review and configuration-test updates before
integration; restoring these files does not authorize dispatch or publication.
Git history preserves the original files; no archived YAML copies are needed.
Shared legacy validators, historical fixtures, release evidence and Python
controllers remain intact. Unknown external callers of the retired dispatch
endpoints have not been verified absent; operators must use the combined entry
point and its documented inputs. Phase 4A retires the remaining historical
endpoints as described below; the Python controller and qualified-source
preparation machinery remain unchanged.

Milestone 2D decreased workflow files from six to four; Phase 4A reduces four to two.
Deleting inactive entry points adds no measured runner-time savings. The actual
v1.2.4 release used one workflow/four jobs and 174 runner-seconds versus 364
seconds for the prior comparable release path (52.2% lower; cache/runner timing
varies). It added no qualification builds or repeated application/browser tests,
and required zero routine manual release dispatches, while preserving protected
owner approval. The earlier freshness refresh and resolver correction are
separate recovery costs, not normal-path savings. Main builder retention and the
combined qualification packet remain unchanged; no storage reduction is claimed.
Historical freshness refresh `45939378824` belongs to source
`b422d7b02074ffa0e0148f7770ac87995b6b4ea2`; it cannot qualify another source.

The standalone v1.2.3 anonymous Docker Engine pull check remains deferred, not
passed and nonblocking; a later release's consumer check cannot clear it.

### Historical v1.2.1 endpoint retirement â€” Phase 4A

This change removes only these two remaining historical workflow files:

| Retired path under `.github/workflows/` | Exact restoration Git blob |
| --- | --- |
| `publish-qualified-image.yml` | `3cf7506af15e95b0500cd9389d5f33ff6a92209c` |
| `ghcr-readonly-diagnostic.yml` | `34eb64f75a8b6513f15b6501532964f5203b465b` |

Both can be restored from commit `68185dec898da5da50a90f7c1ba3613c429d4493`.
The publisher was a frozen v1.2.1 manual interface with `mode` values `inspect`,
`authorize`, `publish`, `publish-first` and `verify-public`, plus an optional
`draft_asset_id`. The diagnostic was a manual v1.2.1 read-only registry probe
with no inputs. Neither is invoked by the maintained workflows. Their known
internal references were configuration/integrity tests, Dependabot exclusions
and this guide. Retained historical execution evidence records 11 publisher
runs (latest October 28, 2026 UTC) and one diagnostic run (October 23, 2026 UTC).
Those records and all original engineering, qualification and publication
evidence remain preserved; deletion does not revoke or replace past results.

The two historical default-branch dispatch endpoints will no longer be available
after integration. Historical operator dispatches are known; unidentified
external scripts or consumers have not been proven absent. Retirement is accepted
with that residual uncertainty. Callers must use the maintained workflows and
their documented inputs; no compatibility wrapper or replacement workflow is
introduced. Existing tags, published images and fixed historical validators and
fixtures remain intact. Actual generic protected publication remains deferred
until the next legitimate separately authorized release; no artificial release
is required for this retirement.

Restoration requires separate authorization and a reviewed feature branch:

```bash
git restore --source=68185dec898da5da50a90f7c1ba3613c429d4493 -- .github/workflows/publish-qualified-image.yml .github/workflows/ghcr-readonly-diagnostic.yml
```

Verify both restored blobs, then coordinate workflow-inventory tests, Dependabot
exclusions and this guide before integration. If GitHub has subsequently disabled
the historical workflow IDs, re-enabling them is a separate authorized external
configuration action. Historical assets, external evidence or approval settings
may also need independent review; restoring YAML does not guarantee operational
readiness or authorize dispatch, tag changes, approval bypass or republication.
Do not change current protected-environment rules or immutable releases merely
to make a historical workflow runnable. Git history supplies the original bytes;
no duplicate workflow, backup tag or archival YAML copy is needed.

### Historical controller and preparer retirement â€” Phase 4C

Current releases use only the maintained quality/security and combined-release
workflows. Standard Docker/Compose distribution and the private/internal-network
deployment boundary are unchanged. The isolated historical controller under
`scripts/release-controller/`, `scripts/prepare-qualified-source.py` and its
companion Python test are retired; their launcher, preparation and replay entry
points are no longer present in current source after integration. No replacement
controller, compatibility wrapper or additional workflow is introduced.

The controller had externally authenticated execution profiles and empty approval
lists. Its helpers, schemas, source catalog and nested tests formed one historical
unit. The preparer reproduced original v1.2.1 qualified payload bytes through an
independently authenticated bootstrap; ordinary application/Docker builds did not
use it. Known internal consumers were its own helper/catalog/tests and archival
documentation. No required maintained workflow or package-script consumer was
identified. Repository searches cannot establish absence of external launchers
or frozen-evidence replay consumers; retirement accepts that residual uncertainty.

Restoration requires separate authorization and the exact paths, modes and blobs
from commit `43d8ecede734e43fbbe896beed474046c563296d`, tree
`1f2b502f2281be42653801538bb92fcd1ae0921c`. The retained external retirement
inventory records every deleted baseline blob. Follow the
[historical preparation and restoration guide](qualified-source-preparation.md)
on a reviewed feature branch, coordinate both documents and retirement tests,
and use normal protected-main PR validation. Original external bootstrap,
interpreter/dependencies, execution profiles, tools, sealed qualified bytes and
evidence must be independently authenticated where applicable. Recoverable Git
source does not demonstrate executable environment restoration or grant approval.

The original 17-file Git LF versus qualified CRLF mapping remains documented.
Historical JavaScript evidence validators/fixtures and active security/compiler
contracts remain intact, including exact source-tag and artifact identities,
builder dispositions, owner publication approval, post-approval revalidation,
24-hour evidence validity, one-hour promotion database freshness, immutable
publication and anonymous consumer verification. Historical evidence, source
tags and published images are preserved. The two previously retired workflow
restoration identities above remain unchanged; restoring tooling does not restore
those dispatch endpoints or authorize publication, registry writes or deployment.

No historical controller tests, release replay or environment recreation is
required merely to retire unused current-source files. Actual generic protected
publication remains deferred until the next legitimate separately authorized
release; it is not a housekeeping blocker. The historical v1.2.3 anonymous Docker
Engine check remains deferred, not passed. Live main-ruleset enforcement must be
observed separately through the next legitimate PR, without manufactured failures,
stale branches, review conversations or prohibited branch operations.

## Weekly dependency maintenance

[Dependabot configuration](../.github/dependabot.yml) checks root npm dependencies,
Docker base images and GitHub Actions weekly. GitHub's default weekly day is
Monday, at a GitHub-assigned time. Updates use ordinary individual PRs targeting
the default branch; no grouping, automatic approval, merging or publication is
configured. See the [official configuration reference](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference).

The Actions entry has no path exclusions after historical workflow retirement.
Both `quality-security.yml` and `release.yml` remain eligible for standard weekly
updates, including actions formerly shared with retired workflows. Review new
full commit SHA pins and their release
references; do not replace SHA pins with floating tags. Docker PRs require review
of both tag and immutable digest, supported platform, final runtime metadata,
package floors and fresh security results. Custom scanner downloads, APK upgrade
constraints and compiler catalogs are not managed by this configuration.

All dependency PRs must pass the existing application, compiler, Compose,
container/security, artifact and eight browser gates. npm updates, including
Playwright, can invalidate the seals on the entire `package.json` and lockfile.
Use the established reviewed compiler catalog/hash coordination process; compiler
payload changes also require official artifact-byte verification. Dependabot has
no catalog regeneration or hash-approval hook. Keep a failed compiler-integrity
check failed until the approved correction is reviewed; never bypass the gate or
ignore useful npm updates to hide the coordination requirement. Dependency PRs
must not increment the application release version or change coordinated image
metadata, publication activation, source tags or environment eligibility. An
accepted dependency change still needs separate protected release authorization.

The existing PR workflow uses read-only permissions and authenticated artifacts,
without registry-write access, protected environments, privileged repository
secrets or `pull_request_target`. PR evidence remains non-promotable. This
configuration does not enable Dependabot security updates or alerts; security
updates were disabled at assessment. Security/notification settings, auto-merge,
branch protections, rulesets and workflow permissions require separate owner
authorization and are unchanged here. Public source/images, standard Docker and
Compose installation and private/internal-network-or-localhost deployment support
remain unchanged.

After authorized push, require consolidated PR quality. After main integration,
verify GitHub accepts the configuration, then observe a natural Dependabot job and
update PR when available, including its read-only quality execution and absence
of publication. Local YAML/contract checks do not establish live bot operation.
If no update is available, record configuration acceptance separately from pending
update-PR observation; do not manufacture an update or weaken pins to force one.

## Reviewed scanner identity

`scripts/ci-toolchain.json` is the single active Trivy version/archive-SHA-256
authority. The maintained workflows and report/freshness validators read it from
their checked-out source; artifacts, environment variables and resolver outputs
cannot select another configuration. Keep scanner updates in reviewed PRs with
the version, official Linux archive identity and checksum coordinated. This
consolidation preserves Trivy 0.76.0 and its approved archive checksum.

Missing, malformed, ambiguous or unsupported configuration fails closed. Workflows
authenticate the download before extraction/execution and check the executed
version before fetching the database. Report versions must match reviewed source.
The role-specific vulnerability/secret gates, historical builder dispositions, fresh database
verification, original 24-hour evidence limit and one-hour promotion limit remain.
Protected publication uses validators from the authenticated release source after
owner approval; a packet cannot override their scanner policy. Historical fixed
fixtures and workflows remain unchanged; interpret historical evidence with its
original Git source/validators rather than granting it new eligibility. Local
stub tests do not establish actual hosted scanner installation or execution.

## Daily published-image security monitoring

The quality workflow also has an isolated daily job at **06:41 UTC** (`41 6 * * *`).
Only this job runs on that schedule. The existing Monday 07:23 UTC source builds,
PR/main validation and ordinary manual quality runs remain separate, with the
monitoring job skipped. Its concurrency lane cannot cancel source validation.

The reviewed target is the complete immutable tuple in `.github/published-image.json`.
The synchronization PR updates it only after authenticated publication and consumer acceptance.
Platform-manifest and configuration pins come from the accepted release evidence.
Future accepted releases require a reviewed target update; neither main's version
nor a mutable registry tag automatically selects a new target.

An empty Docker client configuration and anonymous registry reads retrieve the
immutable digest. Source tag, manifest/configuration hashes, labels, platform and
ordered filesystem identities must match before scanning the authenticated
Docker-save archive. The application container is not run. The job uses the
source-relative centralized Trivy pin, verifies downloaded bytes before executing
and executed version before acquiring a fresh database. Runtime HIGH/CRITICAL
findings or file/configuration secrets fail acceptance; no builder dispositions
apply. Retrieval, identity, scanner, database and malformed-evidence failures also
fail visibly. Maintainers review new findings and suitable fixes through ordinary
review; monitoring never rebuilds, updates dependencies, remediates or publishes.

Artifacts contain only `monitoring.json` and `summary.md`, with a distinct
`published-monitoring` purpose and `promotionEligible:false`, or a constant failure
diagnostic if source/context validation prevents a complete record. Source workflow
identity is separate from the published image identity. Retention is seven days,
matching existing quality diagnostics. Raw configuration, image archives, scanner
matches and authentication material remain temporary and are never uploaded.
Monitoring cannot satisfy source quality or release qualification. Legacy two-job
quality evidence remains supported; new ordinary runs require the exact additional
monitoring job to be completed/skipped while both core jobs succeed.

The cron maintainer must enable appropriate GitHub Actions failure notifications;
notifications do not automatically reach every maintainer. GitHub schedules are
best effort and may be delayed or dropped; inactivity can disable scheduled
workflows in public repositories. Check run history and notification preferences.
First actual scheduled-run acceptance must verify anonymous retrieval, real scanner
execution, fresh intelligence, sanitized artifacts and measured time/storage. Local
synthetic tests establish neither live registry access nor scheduled execution.

## Hosted validation and accepted coverage

Local integrity, workflow, Bash and configuration tests do not substitute for
Linux Docker execution or the Windows artifact/browser transfer. Milestone 1B
quality run [45486924463](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45486924463)
and PR qualification run [45486924580](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45486924580)
passed for commit `5781788ae71813dfea8a86a4b7abf7f7a590b6d0`. Their downloaded
evidence had identical runtime asset and SBOM package inventories. Hosted
coverage equivalence was accepted before removing the redundant PR trigger.

For subsequent PR revisions, require consolidated quality to pass its retained
OCI, scans, SBOM, package floors, hardening, authenticated artifact/ZIP handling
and all eight Windows suites. Failure/cancellation retention is supported by
regression tests and workflow conditions; the successful comparison runs were
not deliberately failed or cancelled. Do not dispatch release qualification or
publication merely to test automatic PR validation.

### Generic version coordination acceptance

Synthetic future-version fixtures and read-only combined verification establish
engineering coverage, not protected publication of a future version. A later,
separately authorized legitimate release must demonstrate exact source/tag and
environment authorization, owner approval, post-approval gates, digest-preserving
publication and actual anonymous Docker Engine pulls. Do not create a test
release or republish v1.2.4 for this purpose.

After a legitimate publication and consumer acceptance, separately review the
complete tuple in .github/published-image.json (version, source, OCI index,
platform manifest and config). Until that reviewed update, daily monitoring
continues scanning the last accepted publication. Its version need not equal the
current development version. Neither release outputs nor a registry latest tag
automatically updates source or monitoring. Standard Docker/Compose installation
and the private/internal-network or localhost deployment boundary are unchanged.

## Security acceptance by artifact role

Runtime images and distributed application artifacts retain HIGH/CRITICAL and
secret blocking. The existing npm audit gate is unchanged. Builder HIGH findings
are advisory by role; builder CRITICAL, secrets, scanner failures and missing,
malformed or unauthenticated evidence still block. MEDIUM, LOW and UNKNOWN
handling is unchanged. Runtime hardening, application and all eight browser
suites remain mandatory; advisory findings cannot skip them.

Sanitized reports retain each finding's original severity, package, installed
and fixed versions. Builder advisoryHighCount records all HIGH occurrences.
Legacy approvedHighCount/unapprovedHighCount count exact matches/nonmatches to
the historical catalog only; rawBlockingVulnerabilities retains the legacy
HIGH/CRITICAL total. None of these legacy counters grants builder acceptance.
The unchanged ci-builder-exceptions.json and historical approvals remain
traceable. Matching exception annotations describe historical approval, not
the basis for advisory treatment. No CVE-specific approval is required for a
new ordinary builder HIGH. Old summaries without advisoryHighCount must be
regenerated through normal authenticated quality validation, never relabeled.

Builder-only placement does not establish harmlessness. Confirmed compromise
or threats to compiler/build integrity or distributed artifacts remain blocking:
stop integration/publication and obtain explicit owner review through the
existing protected PR and publication approval process. Automated provenance
and checksum checks authenticate identity, not absence of malicious behavior.
Do not approve publication while such a concern is unresolved. The role policy
does not override dependency auditing, compiler checks or any integrity failure.

This policy requires explicit owner authorization and independent review of the
exact policy diff before hosted qualification. PR checks execute candidate code
and cannot authorize their own policy change. Protected-main requirements and
publication approval remain unchanged. Freshness stays 24 hours for reused main
evidence and one hour for promotion database evidence. Earlier release and
incident records describe the policy in force at that time and remain intact.

## Official Alpine slim runtime profile

The current source uses the official stable Nginx 1.30.9 Alpine slim image,
pinned by immutable index and linux/amd64 manifest in the existing dependency
metadata. Its Alpine 3.24 repositories remain the official HTTPS main/community
repositories. Routine SM-02 synchronization and SM-03 proposals retain the
reviewed full/slim variant, stable minor track, environment keys and package
floor inventory; switching profiles requires separate review.

The slim base omits the unused full-image dynamic modules and their libraries.
Zevyrn uses the same Nginx configuration and static assets. Shell, BusyBox wget,
OpenSSL tooling and ssl_client are retained. The loopback HTTP health check does
not need ssl_client, but BusyBox HTTPS can use it; removing it is unnecessary for
this optimization. Applicable BusyBox, OpenSSL, musl-utils and zlib security
floors remain enforced against the final SBOM. Package scan coverage requires
all packages named by the reviewed floors. The existing final-stage port reset,
nonroot user, read-only filesystem, capabilities, tmpfs, port 8080, CSP and
SIGQUIT shutdown behavior are preserved. Docker and Compose usage is unchanged.

Compare retained full and slim application OCI images using equivalent
application assets and pinned builder inputs. Report compressed layer bytes,
merged regular-file payload, actual APK inventory and existing hosted security,
health/hardening and browser results. These metrics do not measure Docker host
disk use. This optimization does not change the application version or publish
a release. Historical published-image validation keeps its original environment
and digest-bound identity contracts; current candidate validation remains exact.
