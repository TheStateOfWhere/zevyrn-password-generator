# Zevyrn 1.2.7 — runtime security maintenance and publication recovery — published

- Updates the official Nginx stable Alpine runtime to nginx 1.30.9-r1 and
  busybox, busybox-binsh and ssl_client to 1.37.0-r35. Retains the OpenSSL
  3.5.10-r0 security floors (libcrypto3, libssl3 and openssl).
- Fresh release qualification found zero runtime vulnerabilities and zero secrets;
  all 21 previously reported runtime vulnerability occurrences were absent.
  These are dated scan results, not a permanent vulnerability-free guarantee.
- Corrects publication validation of an authenticated older latest image without
  applying the new candidate's dependency-version environment to it. Historical
  digest/source authentication and common hardening remain enforced; the current
  candidate still requires its exact reviewed configuration.
- Adds sanitized image-validation diagnostics and seven cross-version publication
  regression tests. No credentials or arbitrary environment values are logged.
- Complete source/compiler, Compose, container hardening, health, shutdown, SBOM
  and image-binding checks passed, including all eight archive-bound browser suites.
- Owner-approved protected publication promoted the qualified artifact without
  rebuilding, advanced Docker `latest` and preserved historical version digests.
  Separate anonymous Docker Engine version/digest/latest pulls passed.
- v1.2.6 was qualified but not published because of the corrected release-tooling
  defect ([failed run](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/50344445806)).
  Its source tag and failed workflow remain unchanged; no v1.2.6 image will be
  published retroactively.

No intended application functionality, visual design or deployment requirement
changes. Supported deployments remain private/internal networks or localhost only.
Consumer pulls do not establish application startup or FNXA-DK02 upgrade acceptance.

Published image: `ghcr.io/thestateofwhere/zevyrn:1.2.7` (Linux/amd64).
Moving stable alias: `ghcr.io/thestateofwhere/zevyrn:latest`.
Source tag `v1.2.7`: `736fa1190a8e2af6ba0f961d23308d95189164fd`.
Immutable OCI index: `sha256:242163c857334de347629dd660c4d20d0776e4d9b19db274a8407e6ad7a91b6f`.
[Successful publication and consumer verification](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/50351850112).
[Installation and updates](INSTALLATION.md) use the normal Compose procedure.

# Zevyrn 1.2.6 - qualified but not published

- Refreshes the official Nginx stable Alpine base to 1.30.9 at immutable index
  `sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce`.
  The reviewed Linux/amd64 base contains Nginx 1.30.9-r1, addressing the six
  Nginx findings reported against the published 1.2.5 image.
- Raises the existing busybox, busybox-binsh and ssl_client minimum versions to
  1.37.0-r35, covering CVE-2026-124747 and CVE-2026-38754 plus the associated
  medium/low BusyBox fixes. The refreshed base alone still contains r31, so
  the existing targeted package upgrades remain necessary.
- Retains OpenSSL 3.5.10-r0 minimums and all other existing package security
  floors, runtime hardening, compiler integrity and owner publication approval.
- Coordinates application and local source-build metadata as 1.2.6. No intended
  application functionality, visual design or deployment requirement changes.

This version was qualified but not published; publication failed before any
image copy. It is superseded by published v1.2.7 above. The v1.2.6 source tag
and failed workflow are preserved, as are all historical published image digests.

# Zevyrn 1.2.5 — runtime security maintenance — published

- Updates libcrypto3, libssl3 and openssl to 3.5.10-r0, and busybox,
  busybox-binsh and ssl_client to 1.37.0-r32.
- Fresh qualification found no runtime vulnerabilities or secrets; all 17 previous
  runtime occurrences were absent, including CVE-2026-107494 and CVE-2026-124709.
  These are dated scan results, not a permanent vulnerability-free guarantee.
- Complete source/compiler, Compose, container hardening and regression validation
  passed, including all eight browser suites against the exact retained image.
- Owner-approved protected publication reused the qualified artifact without
  rebuilding, preserved its OCI graph and advanced Docker `latest` normally.
  Actual anonymous Docker Engine version/digest/latest pulls passed separately.
- No intended application functionality, UI or deployment requirement changes.
  Supported deployments remain private/internal networks or localhost only.
  No application startup or FNXA-DK02 upgrade acceptance is implied by the pulls.

Published image: `ghcr.io/thestateofwhere/zevyrn:1.2.5` (Linux/amd64).
Moving stable alias: `ghcr.io/thestateofwhere/zevyrn:latest`.
Source tag `v1.2.5`: `3ecffee2c85e5bf88b4cfb63921e75d52771d4ca`.
Immutable OCI index: `sha256:0696f6cb65509208c4ce4af82bba0aabe9b535ebd1dc171cf4ca1e3e46494aed`.
[Release run 46999352146, attempt 1](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/46999352146)
completed publication and anonymous consumer verification successfully.
Qualification artifact 15668753693 was promoted unchanged; publication artifact
15670291152 and consumer artifact 15671055527 retain the corresponding outcomes.
Later publication-reference documentation commits are not the image source.
See [installation and updates](INSTALLATION.md) for standard Docker/Compose use.

# Distribution status — November 30, 2026

Docker images and Git source tags for v1.2.3 and v1.2.4 were already published.
Their GitHub Release metadata was published on November 30, 2026; v1.2.4 was designated
GitHub Releases Latest at that time. That designation is separate from Docker aliases.
The recommended current stable image is `ghcr.io/thestateofwhere/zevyrn:latest`.

The protected latest bootstrap completed on November 30 in
[run 46497591487](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/46497591487),
attempt 1. Owner approval, post-approval freshness, digest-preserving publication,
actual anonymous Docker Engine 28.0.4 version/digest/latest pulls and hosted
artifact authentication passed. At bootstrap completion, `:latest` and `:1.2.4` selected the immutable
v1.2.4 index recorded below. Temporary main environment eligibility was removed;
original owner protections and exact version-tag allowances were restored.

This later distribution improvement is not a change shipped in the v1.2.4 tag.
At bootstrap closeout, future automatic latest advancement during an ordinary
stable release remained unexercised; the v1.2.5 publication above now records it. The bootstrap consumer did not start a container or test application
health, and no implicit untagged pull was exercised. These operational limitations remain; the six original deferred requirements
are retained separately for independent disposition. The exact
approval-click time was unavailable; the deployment gate release was recorded.
Actual deployment upgrades, including FNXA-DK02, require separate acceptance.
See [installation](INSTALLATION.md) for present-day recommendations. Historical
version-specific changes and dated qualification results follow.

---

# Zevyrn 1.2.4 — release automation maintenance — published, 2026-11-27

- Consolidates automatic PR validation into one quality/security workflow. Linux
  builds, scans, SBOM and hardening checks bind the retained runtime OCI; Windows
  authenticates that archive and runs all eight browser suites without a separate
  application compilation. Canonical compiler-byte checks remain on both platforms.
- Uses the combined release workflow to qualify retained main runtime and
  builder images with fresh vulnerability and file/configuration-secret scans,
  reusing already-bound application, Compose, compiler, SBOM, hardening and browser
  evidence without rebuilding or repeating those tests.
- Preserves the builder's authoritative OCI directly from its single Buildx build,
  verifies exact configuration bytes and ordered layers across Docker loading and
  scanning, and retains sanitized identity diagnostics. Milestone 2B confirmed the
  actual round trip and resolution of the prior configuration mismatch.
- Enables the local source activation controls for exact v1.2.4 tag publication.
  Owner approval, post-approval identity/freshness checks, the original 24-hour
  evidence limit and one-hour promotion database limit remain mandatory. Publication
  preserves the qualified OCI graph; anonymous Docker verification is a separate,
  credential-free consumer job. Verification and quality records remain non-promotable.
- Coordinates application, container, Compose and release-guard metadata at 1.2.4,
  refreshing project/catalog hash anchors without dependency or compiler payload
  changes. The pinned patched Nginx base and package security floors are unchanged.

No intended application functionality, password-generation, dictionary, UI or
deployment requirement changes beyond the visible v1.2.4 version. Existing security
thresholds, exact builder dispositions, runtime hardening and public source/image
availability remain unchanged. Private/internal-or-localhost deployment remains
supported. Artifact storage increases are accepted; optimization is deferred.

Published image: `ghcr.io/thestateofwhere/zevyrn:1.2.4` (Linux/amd64).
Source tag `v1.2.4`: `7459eb85141be8f8ac7745fd180ec3a9b71e0e34`.
Immutable OCI index: `sha256:936ad9a0f9221475fb7864823ad349319a05b2f166024b5a36f7ec23f729ff76`.
[Exact-source main quality 45943394417](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45943394417)
and [protected release 45944211344](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45944211344)
passed. Publication preserved the qualified digest without rebuilding. Anonymous
Docker Engine 28.0.4 tag and digest pulls passed in the isolated consumer job.
Publication-time scans reported zero runtime vulnerabilities/secrets and zero
unapproved blocking builder findings; these are dated observations, not a
guarantee against future findings. Runtime packages included Nginx 1.30.8-r1,
libxml2 2.13.9-r5, libexpat 2.11.0-r0, libxpm 3.5.20-r0 and zlib 1.4-r0.
Later Dependabot, monitoring, scanner centralization, generic version coordination,
main protections and historical tooling retirement are not part of this tag.
The moving Docker `latest` channel is a separately maintained distribution alias;
it does not change the v1.2.4 source tag or its historical Compose default.
GitHub Release Latest is a separate designation.
The historical v1.2.3 anonymous Docker Engine pull remains deferred, not passed
and nonblocking. Historical release records below are preserved.

---

# Zevyrn 1.2.3 — security maintenance — published, 2026-11-24

- Updates the official Nginx stable Alpine base to 1.30.8 at immutable index
  `sha256:6437a63b5c529f0e06162b3f593c0154cff6fa2ea0f94fd7c27928cb399e022d`.
  The validated candidate contains Nginx 1.30.8-r1, libxml2 2.13.9-r3,
  libxpm 3.5.20-r0, zlib 1.4-r0 and libexpat 2.10.0-r0, with patched
  libcrypto3/libssl3 3.5.9-r1. Existing package security floors are retained,
  including the explicit libxml2 floor added by the correction.
- Remediates the previously reported runtime Nginx findings, including
  CRITICAL CVE-2026-113425, CVE-2026-121810, CVE-2026-123007 and CVE-2026-123633,
  and HIGH CVE-2026-118899 and CVE-2026-123634; also remediates HIGH
  CVE-2026-86144 in libxml2 and the reported lower-severity runtime findings.
- Separates runtime scanning, builder scanning, SBOM generation and final
  acceptance, with actionable failure summaries identifying scope, image,
  findings, fixed versions, dispositions and scanner/database information.
- Retains available sanitized security evidence on qualification/publication
  validation failures. Secret matches and sensitive snippets remain excluded;
  published SBOM inventories retain image binding without arbitrary image labels.
- Corrects builder-disposition validation so remediated findings need not remain
  present. Zero through three remaining exact authorized Undici occurrences can
  pass; unapproved HIGH, CRITICAL and secret findings continue to block.
- Coordinates application, container, Compose and release-guard metadata at
  1.2.3 while retaining the compiler artifact verification and refreshed exact
  project/catalog hash anchors. Dependency versions and compiler payloads are unchanged.

No intended changes to application functionality, password generation, dictionary,
UI behavior or deployment requirements. The visible version changes to v1.2.3.
Nonroot/read-only hardening, private/internal-or-localhost support, Linux/amd64,
existing Compose compatibility, security thresholds, authorized builder-only
dispositions, freshness requirements and protected publication approval are retained.

## Engineering acceptance and publication status

The Phase 1 candidate `6b450f0f3663706302529f9a19025061677782d9` passed
[quality/security run 45342687883](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45342687883)
and [PR qualification run 45342687863](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45342687863)
on their first attempts on 2026-11-24. Fresh Trivy 0.76.0 scans reported zero
runtime vulnerabilities of any severity and zero detected secrets. The builder
retained three authorized HIGH findings, twelve MEDIUM and four LOW findings,
with zero unapproved blocking findings and zero detected secrets. Builds, SBOM,
237 Linux host tests, eight browser suites and runtime hardening checks passed.

For comparison, the same day's fresh scan of the exact published v1.2.2 digest
reported four CRITICAL, three HIGH, ten MEDIUM and four LOW runtime findings.
These are dated findings, not a guarantee against future disclosures.

Published image: `ghcr.io/thestateofwhere/zevyrn:1.2.3` (Linux/amd64).
Source tag `v1.2.3`: `225cd722e8a8b6500318d2990da5af9e369f2518`.
Immutable OCI index: `sha256:51faf9a1f87479ce1d79a23996d9dd83043e134b5a9e2596601bcdfa8f52aec5`.
[Final-source qualification 45348149388](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45348149388)
and [protected publication 45435337501](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/45435337501)
passed; the same qualified artifact was published without rebuilding. Accepted
publication-time runtime scans reported zero vulnerabilities/secrets and zero
unapproved blocking builder findings. These dated results do not transfer
qualification to another source. PR-only evidence remains non-promotable.
The historical anonymous Docker Engine pull remains deferred, not passed and
nonblocking; anonymous registry metadata retrieval is verified. The Nginx base
digest above is distinct from the published application index. Existing
tags/images remain immutable.

# Zevyrn 1.2.2 — security maintenance — 2026-11-17

- Incorporates the runtime package maintenance validated at
  `7b82c4970b7c724c030a8c1da9d43981d09cc76c`.
- Requires patched libexpat, zlib, libxslt and musl-utils while retaining
  the existing Alpine branch, pinned base images and other security floors.
- Aligns application, container and installation metadata with version 1.2.2.

Application behavior, password generation, dictionary, UI layout, runtime
configuration, security gates and the three approved builder-only exceptions
are unchanged. The visible version text changes to v1.2.2.

Published image: `ghcr.io/thestateofwhere/zevyrn:1.2.2` (Linux/amd64).
Source commit: `76696d1d573feaa455ca31a00c9e86a3c6f08c4e`.
Immutable OCI index: `sha256:4992d66fcbc8a73723f2cf9a65eba86f4c4048acdf8359032895ae5e5d4fca31`.

[Final-source qualification](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/44031484596)
passed application/configuration checks, exact OCI and asset identity validation,
builder/runtime vulnerability and secret scans, runtime SBOM generation, hardened
runtime checks and all eight Microsoft Edge browser suites. The
[protected publication](https://github.com/TheStateOfWhere/zevyrn-password-generator/actions/runs/44033904930)
rescanned and published that qualified OCI archive without rebuilding it.

At publication, the runtime had zero HIGH/CRITICAL findings and no detected
secrets, including image-configuration secrets. One MEDIUM finding remained:
`CVE-2026-94287` in `libxpm 3.5.19-r0` (reported fix: `3.5.20-r0`).
Three scoped builder-only HIGH findings in npm-bundled Undici 6.29.0 remained
visible under the existing approved policy; they are outside the shipped runtime.
See [security policy and limitations](SECURITY.md#published-release-qualification).
These dated results are not a guarantee against future findings.

Supported deployment remains private/internal networks or localhost only.
No intended application feature or configuration changes accompany this release.

# Zevyrn 1.2.1 — published 2026-10-27

- Keep existing passwords when generation fails without a settings change.
  Changing the active settings still clears results that no longer apply.
- Show copying, success and failure feedback on the Copy control you used,
  including in long batches. Delayed responses cannot replace newer feedback.
- Provide clear reload guidance when the application cannot start, and keep
  generation unavailable until initialization succeeds.
- Show a compact summary of the active password settings as you edit them.
- Identify spaces, including leading and trailing spaces, separately from the
  password text. Selection and copying preserve the exact characters.
- Support Docker source builds from an ordinary Git checkout without historical
  workspace preparation, while retaining compiler and dependency integrity checks.
- Clarify Compose installation, supported platforms, updates, health checks,
  startup troubleshooting and reporting problems without exposing secrets.

Password-generation algorithms, the dictionary, entropy requirements, approved
visual themes and legacy installation compatibility remain unchanged.

The published v1.2.1 image was built from source commit
`d358bb49cdf28ec278f7979e81fbd1fc36a35031`. Its tag, image, archives and
qualification records remain historical evidence for those exact bytes.
The v1.2.2 preparation does not overwrite or requalify them.

# Zevyrn 1.2.0 — 2026-10-17

Additive Zevyrn-native standalone, Traefik and Caddy installation examples use
the `zevyrn` service, `zevyrn:1.2.0-local` image and `ZEVYRN_*` settings. Legacy
KeySmith installation files remain unchanged and supported. New settings accept
legacy variable fallbacks; a nonempty Zevyrn setting wins. Separate Traefik
configuration directories prevent duplicate route loading.

Installation documentation separates new installations from existing updates.
Password generation, security protections, themes and deployment hostnames are
unchanged. Docker images are not published; build from source.

# Zevyrn 1.1.0 — historical

Zevyrn replaced KeySmith branding with the Gradient Eye logo and five accessible
themes, preserving password-generation behavior. README screenshots are genuine
v1.1.0 captures. The published v1.1.0 tag and release remain unchanged.

# KeySmith 1.0.0

Browser-only password generation with Readable, Strong Random and Custom Policy
profiles; Focus and Password Sheet views; copying controls, Large Text and five
themes. The source includes regression tests, a hardened static Nginx runtime,
and standalone, Traefik and Caddy Compose examples.

Build from source using README.md. No official public KeySmith container image
is provided by this source package. Linux/amd64 is the supported container target.
The application is MIT-licensed; dictionary attribution and separate licenses are
retained under data/ and bundled into /licenses/.
