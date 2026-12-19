# Security

## Reporting a problem

Please report security problems privately, not in a public issue: use [Report a vulnerability](https://github.com/omnone/pyRanoid/security/advisories/new) on GitHub. Include what you found, how to reproduce it, and the pyRanoid version (`uv tool list` or `pipx list` shows it). Confirmed problems are fixed in a new release.

Only the latest release gets security fixes.

## What pyRanoid protects

- **The contents of the hidden files.** They are encrypted with AES-256-GCM. In password mode the key comes from Argon2id (3 passes, 64 MiB, 4 lanes) with a random 32-byte salt. In RSA mode a random 256-bit password is used instead, and it is stored encrypted with your RSA public key (OAEP with SHA-256), so only the matching private key can extract the files.
- **The integrity of the hidden files.** GCM authenticates the data: a wrong password, a wrong key or a changed carrier file gives an error, never altered files. Nothing is decompressed or extracted before that check passes.
- **Your file system on extraction.** File names from the archive cannot escape the folder you extract into.

## What pyRanoid does not protect

- **The fact that something is hidden.** Data is stored in the lowest bit of each pixel's colors or each sound sample, which statistical tools can detect. pyRanoid hides files from casual view, not from a determined analyst.
- **The size of the hidden data.** The payload length is stored unencrypted at the start of the image, the first video frame or the first audio samples.
- **Weak passwords.** Argon2id makes each guess slow and memory-hungry, but a short or common password can still be guessed.
- **A compromised computer.** Malware or a keylogger on the machine where you type the password or keep the private key defeats any encryption.
- **Recompressed carriers.** Messengers, social networks and streaming sites recompress pictures, videos and audio, which destroys the hidden data. This loses the files but does not expose them.
- **Lost secrets.** There is no recovery: a forgotten password or a lost private key means the files are gone.
