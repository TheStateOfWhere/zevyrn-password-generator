# Zevyrn (pronounced “ZEV-urn”)

**Secure passwords. Easy on the eyes.**

Current published stable version: **1.2.4**, available as
`ghcr.io/thestateofwhere/zevyrn:latest` or `:1.2.4` for **Linux/amd64**.

Generate passwords in your browser with Readable, Strong Random and Custom Policy
profiles, single-password and batch views, copying controls, Large Text and five
themes: Zevyrn, Midnight, Aurora, Dusk and Slate.

Passwords use browser Web Crypto. There is no backend password storage, telemetry
or external dictionary service. Only the selected theme is saved. Clear does not
erase OS clipboard history or securely wipe memory.

## Supported deployment

Zevyrn source code and Docker images are publicly downloadable. Running deployments
are intended and supported only on **private/internal networks or localhost**.
**Direct public-internet deployment is not supported.** Operators are responsible
for access control, network exposure and appropriate HTTPS configuration; Zevyrn
has no application login. Private placement does not eliminate browser,
application or dependency risks. See [security boundaries](SECURITY.md).

## Quickstart: prebuilt Docker image

Use maintained Docker Engine 28+ (or Docker Desktop in Linux-container mode),
Docker Compose v2 supporting `--wait`/`--wait-timeout`, and `curl`.
Native ARM, amd64 emulation and Windows-container execution are not validated
supported targets. Git, Node.js, npm and Buildx are unnecessary for this image.

For a **new installation**, use a dedicated deployment directory, not a source
checkout. The following commands use a POSIX shell; in PowerShell use `curl.exe`.

```sh
mkdir zevyrn
cd zevyrn
curl --fail --location https://raw.githubusercontent.com/TheStateOfWhere/zevyrn-password-generator/main/compose.ghcr.yaml --output compose.yaml
docker compose config
docker compose pull
docker compose up -d
docker compose ps
```

Wait for the container to report `healthy` (repeat `docker compose ps` while it
is starting), then check:

```sh
curl --fail http://127.0.0.1:18080/healthz
```

Expect HTTP 200 and `ok`; open **http://localhost:18080** on the Docker host.
The example binds host port 18080 to loopback and container port 8080. It needs no
database, persistent application volume or application environment configuration.
With a remote Docker context, localhost belongs to the Docker host. See
[installation and prerequisites](INSTALLATION.md#prebuilt-image-recommended).

## Updating Zevyrn

Read the [release notes](RELEASE-NOTES.md), then in the same deployment directory:

```sh
docker compose pull
docker compose up -d
docker compose ps
```

**Pulling alone does not update a running container.** `docker compose up -d`
applies the changed image or configuration. Wait for `healthy`, repeat the
`/healthz` check above using your configured port, and verify your internal HTTPS
route if present. Zevyrn does not automatically update running containers.

`latest` is a moving alias for the approved stable release. Explicit version or
digest selections remain pinned until you change them. Optional `.env` selections:

```dotenv
# Hold version 1.2.4 instead of following latest:
ZEVYRN_IMAGE=ghcr.io/thestateofwhere/zevyrn:1.2.4
```

For exact selection, use
`ghcr.io/thestateofwhere/zevyrn:1.2.4@sha256:936ad9a0f9221475fb7864823ad349319a05b2f166024b5a36f7ec23f729ff76`.
This index belongs to published source `7459eb85141be8f8ac7745fd180ec3a9b71e0e34`.

An existing version/digest-pinned deployment needs an intentional one-time change
of its image selection to `ghcr.io/thestateofwhere/zevyrn:latest` to follow stable
updates. Keep your existing deployment settings, environment files, project and
service names, ports, TLS paths and original Compose command options. Shell image
overrides take precedence over `.env`. Do not replace an existing deployment with
this new-install quickstart or rename its Compose file/project as an update.
See [updates and pin migration](INSTALLATION.md#updating-a-prebuilt-installation).

## Other supported installation methods

| Method | Instructions |
| --- | --- |
| Published image, ports and optional pins | [Prebuilt installation](INSTALLATION.md#prebuilt-image-recommended) |
| Access from other internal devices | [Internal access](INSTALLATION.md#access-from-other-internal-devices) and [existing internal proxy](INSTALLATION.md#optional-reverse-proxy) |
| Build from reviewed source | [Source-build installation](INSTALLATION.md#optional-source-build-installation) using `compose.zevyrn.yaml` |
| Source build with Traefik or Caddy and existing certificates | [Traefik](INSTALLATION.md#traefik) or [Caddy](INSTALLATION.md#caddy) |
| Existing KeySmith deployment | [Existing installations](INSTALLATION.md#existing-installations); retain its original files and names |
| Health, logs, HTTPS and loading problems | [Diagnostic checklist](INSTALLATION.md#diagnostic-checklist) |

The repository-root `compose.yaml` deliberately retains the legacy source-build
installation. It is different from the prebuilt example saved as `compose.yaml`
in your separate deployment directory. Choose one complete Compose example;
the Traefik/Caddy files are alternatives, not overlays on the prebuilt file.
Source builds are different artifacts and do not inherit published-image
qualification. Preserve tests and pinned build inputs.

For other internal devices, use your controlled internal HTTPS hostname and
normally trusted certificate. Remote plain HTTP does not provide the secure
browser context required for copying. No particular proxy, shared network or
certificate authority is assumed. Keep private keys outside the repository;
never treat `curl -k` as successful HTTPS verification.

Docker image publication, Git source tags and GitHub Release entries are separate.
The images and source tags for v1.2.3/v1.2.4 exist; their GitHub Release entries
have not yet been created as of November 30, 2026. The GitHub Releases Latest
designation still points to v1.2.2; it does not control Docker `latest`.
See [publication records](RELEASE-NOTES.md) and the
[maintainer release process](docs/RELEASING.md).

## Screenshots

Captured from the accepted, unreleased development baseline `0fa0a77a` at
1280px desktop and 390px mobile widths. All visible passwords are public,
deterministic demonstration data and must never be used as credentials.
Clipboard feedback is shown using a simulated success response.

### Main interface and active settings

![Unreleased Zevyrn desktop with a Readable password and active settings summary](docs/screenshots/desktop-zevyrn.jpg)

### Five-password batch and local copy feedback

![Unreleased Zevyrn Strong Random batch in Midnight, with Copied feedback beside the first password](docs/screenshots/batch-five-zevyrn.jpg)

### Mobile layout

![Unreleased Zevyrn mobile interface with a Readable password and active settings summary](docs/screenshots/mobile-zevyrn.jpg)

Earlier v1.1.0 theme previews remain available for historical reference:
[Midnight](docs/screenshots/desktop-midnight.jpg),
[Aurora](docs/screenshots/desktop-aurora.jpg),
[Dusk](docs/screenshots/desktop-dusk.jpg) and
[Slate](docs/screenshots/desktop-slate.jpg). The current visual themes are unchanged.

## Development and licensing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local tests and [SECURITY.md](SECURITY.md)
for reporting and security boundaries. Other CPU architectures and physical mobile,
screen-reader and full cross-browser behavior have not been qualified. Existing
automated browser coverage uses Microsoft Edge on Windows.

Application: [MIT](LICENSE). Dictionary data retains its separate licenses and
[attribution](data/NOTICE.md). Application and third-party notices are included in
the built `/licenses/` assets. Historical project names in `data/NOTICE.md` are
retained verbatim to preserve pinned dictionary attribution and provenance; the
current product name is Zevyrn.

Project: [TheStateOfWhere/zevyrn-password-generator](https://github.com/TheStateOfWhere/zevyrn-password-generator).
The [repository rename notes](docs/REPOSITORY-RENAME.md) describe the completed
rename and retained compatibility identifiers. Existing Docker image,
service, project and `KEYSMITH_*` configuration names remain compatible.
