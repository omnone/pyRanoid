# CLI Usage

**Commands:** `encrypt`, `decrypt`, `keygen`, `capacity`, `install-launcher`  

**Run:**
```bash
pyranoid <command> [options]
# or from a checkout
uv run pyranoid <command> [options]
```

## Modes
- **Password Mode:** Encrypt/decrypt with a password  
- **RSA Mode:** Encrypt/decrypt with RSA key pairs  

---

## 1. Key Generation
Generate 4096-bit RSA keys.  
```bash
pyranoid keygen [-priv PATH] [-pub PATH]
```
- Prompts to encrypt private key (recommended)  

---

## 2. Encrypt
Hide one or more files in an image, video or audio file. Files are compressed, then encrypted.  
A carrier ending in `.mkv`, `.mp4`, `.mov`, `.m4v`, `.webm` or `.avi` is a video, and one ending in `.wav`, `.flac`, `.mp3`, `.m4a`, `.aac`, `.ogg`, `.opus` or `.aiff` is audio; both need FFmpeg.  
```bash
pyranoid encrypt <carrier> <file> [<file> ...] [options]
```
**Options:**  
- `-o PATH` – output: a `.png` for an image (default: `output.png`), a `.mkv` for a video (default: `output.mkv`), a `.flac` for audio (default: `output.flac`)  
- `--public-key PATH` – RSA mode  
- `-p [PASSWORD]` – password mode  

---

## 3. Decrypt
Extract the hidden files from an image, video or audio file.  
```bash
pyranoid decrypt <carrier> [options]
```
**Options:**  
- `-d PATH` – output directory  
- `--private-key PATH` – RSA mode  
- `-p [PASSWORD]` – password mode  
- `-k PASSWORD` – RSA key password  

---

## 4. Capacity
Show how much an image, video or audio file can hide (more if the files compress).  
```bash
pyranoid capacity <carrier>
```

---

## 5. App Menu Launcher
Add the GUI to your desktop's app menu (needs the `gui` extra).  
```bash
pyranoid install-launcher
```

---

## Examples
**Password Mode**
```bash
pyranoid capacity photo.png
pyranoid encrypt photo.png secret.txt notes.pdf -o hidden.png -p
pyranoid decrypt hidden.png -p -d ./output

pyranoid encrypt clip.mp4 secret.txt notes.pdf -o hidden.mkv -p
pyranoid decrypt hidden.mkv -p -d ./output

pyranoid encrypt song.mp3 secret.txt -o hidden.flac -p
pyranoid decrypt hidden.flac -p -d ./output
```

**RSA Mode**
```bash
pyranoid keygen
pyranoid encrypt photo.png file.pdf --public-key public.pem -o hidden.png
pyranoid decrypt hidden.png --private-key private.pem -d ./output
```