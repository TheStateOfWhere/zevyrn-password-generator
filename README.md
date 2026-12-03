# Zevyrn (pronounced “ZEV-urn”)

**Secure passwords. Easy on the eyes.**

Current published stable version: **1.2.5**, available as
`ghcr.io/thestateofwhere/zevyrn:latest` or `:1.2.5` for **Linux/amd64**.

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
# Hold version 1.2.5 instead of following latest:
ZEVYRN_IMAGE=ghcr.io/thestateofwhere/zevyrn:1.2.5
```

For exact selection, use
`ghcr.io/thestateofwhere/zevyrn:1.2.5@sha256:0696f6cb65509208c4ce4af82bba0aabe9b535ebd1dc171cf4ca1e3e46494aed`.
This index belongs to published source `3ecffee2c85e5bf88b4cfb63921e75d52771d4ca`.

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
GitHub Release entries are maintained separately after successful publication.
See [GitHub Releases Latest](https://github.com/TheStateOfWhere/zevyrn-password-generator/releases/latest)
for the current metadata entry.
That designation is separate from Docker `latest`.
See [publication records](RELEASE-NOTES.md) and the
[maintainer release process](docs/RELEASING.md).

## Application preview

Screenshots show published **Zevyrn v1.2.4**. Displayed passwords are public
demonstration values and must not be used as credentials. The mobile preview uses
browser viewport emulation. Select an image to view the original full-page PNG.

<p>
  <a href="docs/screenshots/readable-desktop.png"><img src="docs/screenshots/readable-desktop.png" alt="Zevyrn v1.2.4 desktop showing the Readable profile and a generated demonstration password" width="640"></a>
</p>

*Readable profile on desktop.*

<p>
  <a href="docs/screenshots/readable-mobile.png"><img src="docs/screenshots/readable-mobile.png" alt="Zevyrn v1.2.4 Readable profile in an emulated mobile viewport" width="180"></a>
  <a href="docs/screenshots/batch-five-desktop.png"><img src="docs/screenshots/batch-five-desktop.png" alt="Zevyrn v1.2.4 desktop showing five generated Strong Random demonstration passwords" width="400"></a>
</p>

*Supporting previews: Readable on mobile and a five-password batch.*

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
