# Changelog

All notable changes to pyRanoid are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [2.1.0] - 2026-12-19

### Added

- Hide files in videos: `pyranoid encrypt clip.mp4 notes.txt -o hidden.mkv`. The files fill one frame after another, and the result is a lossless FFV1 `.mkv` with the original sound. `decrypt` and `capacity` take videos too, and so does the app. Videos need FFmpeg.
- Hide files in audio: `pyranoid encrypt song.mp3 notes.txt -o hidden.flac`. Any audio FFmpeg reads works as the carrier, and the result is a lossless 16-bit `.flac` where only the lowest bit of each sample changed. A 3-minute song holds about 2 MB. The app takes audio too.
- A progress bar in the app and the command line while hiding or extracting. If FFmpeg fails partway, nothing is left behind: the video or audio is written in /tmp and moved into place only when it is complete.

## [2.0.0] - 2026-12-19

The first tagged release. Images made since the 2025 rewrite still open, including ones made before compression was added. Images from before that rewrite do not.

### Added

- A new GTK4 / libadwaita app:
  - a Hide/Extract switch, drag and drop, and a list of files to hide;
  - a live check of whether the files fit, a password strength label, and the system's dark mode;
  - **Show in Folder** or **Open Folder** when the work is done.
- `pyranoid encrypt` hides several files at once.
- `pyranoid capacity <image>` shows how much an image can hold.
- `pyranoid install-launcher` adds the app to your desktop's app menu.
- Files are compressed before they are encrypted, so more fits in the same image.
- CI checks the lockfile and the built wheel, Dependabot keeps dependencies current, and pushing a `v*` tag publishes a GitHub release.

### Changed

- The app is now an optional extra, `pyranoid[gui]`, so the command-line tool installs without GTK.
- The output image must be a `.png`. JPEG and other lossy formats would destroy the hidden data, so they are refused before you type a password.
- Dependencies are updated to cryptography 51, Pillow 13, NumPy 2.4+ and Rich 15. Python 3.11+ is supported; CI tests 3.11 and 3.14.
- Run the tool with `pyranoid` and `pyranoid-gui`. `main.py` is gone.

### Fixed

- Temporary files no longer land in, or stay in, the folder you run pyRanoid from.
- A wrong password or key now says so clearly.
- An image with nothing hidden in it now says "This image holds no pyRanoid data" instead of giving an empty or misleading error.
- Two files with the same name are refused instead of one silently replacing the other.
- A wrong password for an encrypted private key always reports "Incorrect password". About 1 time in 256, it used to give a key parsing error instead.
- The app no longer changes its window from a background thread, which could crash it.
- The app's window layout and icon now ship in the package, so an installed copy starts.

[2.1.0]: https://github.com/omnone/pyRanoid/releases/tag/v2.1.0
[2.0.0]: https://github.com/omnone/pyRanoid/releases/tag/v2.0.0
