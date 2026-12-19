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
Hide one or more files in an image. Files are compressed, then encrypted.  
```bash
pyranoid encrypt <image> <file> [<file> ...] [options]
```
**Options:**  
- `-o PATH` – output image, must end in `.png` (default: `output.png`)  
- `--public-key PATH` – RSA mode  
- `-p [PASSWORD]` – password mode  

---

## 3. Decrypt
Extract hidden file.  
```bash
pyranoid decrypt <image> [options]
```
**Options:**  
- `-d PATH` – output directory  
- `--private-key PATH` – RSA mode  
- `-p [PASSWORD]` – password mode  
- `-k PASSWORD` – RSA key password  

---

## 4. Capacity
Show how much an image can hide (more if the files compress).  
```bash
pyranoid capacity <image>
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
```

**RSA Mode**
```bash
pyranoid keygen
pyranoid encrypt photo.png file.pdf --public-key public.pem -o hidden.png
pyranoid decrypt hidden.png --private-key private.pem -d ./output
```