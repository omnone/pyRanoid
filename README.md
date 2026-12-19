<p align="center">
  <img src="src/pyRanoid/io.github.omnone.pyRanoid.png" width="96" alt="pyRanoid icon">
</p>

<h1 align="center">pyRanoid</h1>

<p align="center">
  <b>Hide encrypted files inside ordinary images.</b><br>
  AES-256-GCM with Argon2id or RSA-4096, with a GTK4 app and a CLI.
</p>

<p align="center">
  <a href="https://github.com/omnone/pyRanoid/actions/workflows/ci.yaml"><img src="https://github.com/omnone/pyRanoid/actions/workflows/ci.yaml/badge.svg" alt="CI"></a>
  <a href="https://github.com/omnone/pyRanoid/releases/latest"><img src="https://img.shields.io/github/v/release/omnone/pyRanoid" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python 3.11+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT license"></a>
</p>

pyRanoid compresses and encrypts your files, then tucks them into the lowest bit of each pixel's colors. The picture looks the same; only someone with the password or the private key can get the files back.

<p align="center">
  <img src="screenshot.png" width="420" alt="pyRanoid hiding two files in a sunset picture">
</p>

## Quick start

```bash
uv tool install git+https://github.com/omnone/pyRanoid
pyranoid capacity photo.png                          # how much fits
pyranoid encrypt photo.png secret.pdf -o hidden.png -p
pyranoid decrypt hidden.png -d ./extracted -p
```

For the app, see [Install](#install).

## How it works

```mermaid
flowchart LR
    A[Your files] --> B[tar + gzip]
    B --> C["AES-256-GCM<br/>(key from Argon2id)"]
    C --> D["Lowest bit of each<br/>pixel color"]
    D --> E[PNG image]
```

Pick one of two ways to protect the files:

- **Password**: the encryption key is derived from your password with Argon2id, which makes guessing passwords slow and expensive.
- **RSA key**: pyRanoid encrypts with a random password and stores that password encrypted with your RSA public key (4096-bit, OAEP). Only the matching private key can extract the files, so nothing secret has to be shared.

AES-GCM is authenticated: a wrong password, a wrong key or an edited image gives a clear error, never garbage files.

## Features

- Hide one or many files in a PNG or JPG; the result is always a lossless PNG
- See how much an image can hold before you start
- GTK4 / libadwaita app with drag and drop, a live "fits" check, password strength and dark mode
- Command-line tool for scripts and terminals
- Password-protected RSA private keys, generated with `pyranoid keygen`
- Images made with any version since the 2025 rewrite still open

## Install

pyRanoid needs Python 3.11+. The commands below use [uv](https://github.com/astral-sh/uv); `pipx install` works too.

**Command line only:**

```bash
uv tool install git+https://github.com/omnone/pyRanoid
```

That installs the latest code. To install a release, add its tag: `git+https://github.com/omnone/pyRanoid@v2.0.0`. Each [release](https://github.com/omnone/pyRanoid/releases) also has the wheel to download.

**With the app:** first install GTK4, libadwaita and the libraries PyGObject is built against.

<details>
<summary>Fedora</summary>

```bash
sudo dnf install gcc pkgconf-pkg-config python3-devel cairo-gobject-devel gobject-introspection-devel gtk4 libadwaita
```

</details>

<details>
<summary>Ubuntu 24.04+ / Debian 13+</summary>

```bash
sudo apt install pkg-config python3-dev libcairo2-dev libgirepository-2.0-dev gir1.2-gtk-4.0 gir1.2-adw-1
```

</details>

Then install pyRanoid with the `gui` extra, and optionally add it to your app menu:

```bash
uv tool install "pyranoid[gui] @ git+https://github.com/omnone/pyRanoid"
pyranoid install-launcher
```

## Usage

### App

Run `pyranoid-gui`, or open pyRanoid from your app menu.

1. Choose **Hide** or **Extract** at the top.
2. Choose or drop a carrier image. pyRanoid shows how much it can hide.
3. To hide: add or drop the files. A green line confirms they fit.
4. Enter a password, or switch **Protect with** to **RSA key** and choose a key.
5. Click **Hide Files** or **Extract Files** and pick where to save. When it is done, **Show in Folder** or **Open Folder** takes you to the result.

### Command line

```bash
pyranoid capacity photo.png                                      # how much fits
pyranoid encrypt photo.png notes.txt scan.pdf -o hidden.png -p   # hide, prompts for a password
pyranoid decrypt hidden.png -d ./extracted -p                    # extract

pyranoid keygen                                                  # RSA mode: make a key pair
pyranoid encrypt photo.png notes.txt -o hidden.png --public-key public_key.pem
pyranoid decrypt hidden.png -d ./extracted --private-key private_key.pem
```

See [CLI.md](CLI.md) for every option.

## Good to know

- **Send the PNG as a file.** Messengers and social networks recompress pictures, and recompression wipes the hidden data. Email, cloud storage and USB sticks are fine.
- **Hidden, not undetectable.** Statistical tools can tell that an image's pixels were changed. They cannot read the files without the password or key.
- **Capacity is about 3 bits per pixel.** A 12-megapixel photo holds about 4.3 MB, more if the files compress well.
- **There is no recovery.** A forgotten password or a lost private key means the files are gone.
- **Let the CLI prompt for passwords.** Use `-p` on its own: `-p mypassword` ends up in your shell history.

[SECURITY.md](SECURITY.md) has the full list of what pyRanoid protects and what it does not.

## Development

Install the system packages from "With the app" first: `make install` builds PyGObject.

```bash
git clone https://github.com/omnone/pyRanoid.git
cd pyRanoid
make install     # dependencies, dev tools and the package in editable mode (uv)
make run-gui     # or: make run-cli
make test        # unit and integration tests
make lint        # ruff lint and format checks, as CI runs them
make format      # fix lint issues and format
make build       # wheel and sdist in dist/
```

Run `make help` for the rest (coverage reports, unit or integration tests only).

<details>
<summary>Project layout, CI and releasing</summary>

```
src/pyRanoid/
├── utils.py       # compression, encryption and hiding in pixels
├── cli.py         # the pyranoid command
├── gui.py         # the GTK4 / libadwaita app
├── pyRanoid.ui    # its layout (GTK Builder)
└── io.github.omnone.pyRanoid.png   # app icon
src/tests/         # unit/ and integration/ tests
```

CI checks that `uv.lock` is up to date, runs `make lint` and `make test`, and builds and checks the wheel, on Python 3.11 and 3.14 for every push and pull request to `master`. Dependabot opens one grouped pull request a month for GitHub Actions and one for Python packages.

**Releasing:**
1. Add a section for the new version to [CHANGELOG.md](CHANGELOG.md).
2. Set the new `__version__` in `src/pyRanoid/__init__.py` and commit both changes.
3. Tag that commit and push both: `git tag v2.0.1 && git push origin master v2.0.1`.

CI then tests the tag, builds the wheel and sdist, and publishes them as a GitHub release. The release notes are the version's CHANGELOG.md section, and the release fails if that section is missing.

</details>

## Contributing

Issues and pull requests are welcome. Please make sure `make lint` and `make test` pass, and add tests for new behavior. Report security problems privately, as [SECURITY.md](SECURITY.md) describes.

## License

[MIT](LICENSE). If pyRanoid is useful to you, a ⭐ on GitHub is appreciated.
