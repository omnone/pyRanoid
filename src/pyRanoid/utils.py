# ============================================================================================
# MIT License
# Copyright (c) 2025 Konstantinos Bourantas

# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:

# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.

# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
# Part of the code was taken from:
# https://itnext.io/steganography-101-lsb-introduction-with-python-4c4803e08041
# ============================================================================================

"""
Utility functions for steganography operations.

This module provides functions for encrypting files into images and decrypting
files from images using steganography techniques (LSB - Least Significant Bit).
The files are packed into a gzip-compressed tar archive and encrypted before hiding.
"""

import os
import secrets
import struct
import tarfile
import tempfile

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from PIL import Image

CHUNK_SIZE = 64 * 1024
LENGTH_HEADER_BITS = 32
SALT_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536
ARGON2_PARALLELISM = 4

RSA_KEY_SIZE = 4096
PASSWORD_LENGTH = 32

PASSWORD_LENGTH_FIELD_BYTES = 4
SMALLEST_PAYLOAD_BYTES = PASSWORD_LENGTH_FIELD_BYTES + SALT_SIZE + NONCE_SIZE + TAG_SIZE
RSA_PAYLOAD_FRAMING_BYTES = SMALLEST_PAYLOAD_BYTES + RSA_KEY_SIZE // 8
ARCHIVE_FRAMING_BYTES = 1024
TAR_ENTRY_BYTES = 512
GZIP_BLOCK_BYTES = 16 * 1024
GZIP_BLOCK_HEADER_BYTES = 5

WRONG_SECRET_MESSAGE = "Wrong password or key, or the image was modified"

# --------------------------------------------------------------------------------------------


def generate_rsa_keypair(key_size=RSA_KEY_SIZE):
    """
    Generate an RSA key pair for encrypting/decrypting passwords.

    :param key_size: Size of the RSA key in bits (default: 4096).
    :type key_size: int
    :return: Tuple of (private_key, public_key).
    :rtype: tuple
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    public_key = private_key.public_key()
    return private_key, public_key


# --------------------------------------------------------------------------------------------


def save_private_key(private_key, filepath, password=None):
    """
    Save an RSA private key to a file.

    :param private_key: The RSA private key to save.
    :type private_key: rsa.RSAPrivateKey
    :param filepath: Path where the private key will be saved.
    :type filepath: str
    :param password: Optional password to encrypt the private key (recommended).
    :type password: str or None
    """
    if password:
        encryption_algorithm = serialization.BestAvailableEncryption(
            password.encode("utf-8")
        )
    else:
        encryption_algorithm = serialization.NoEncryption()

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption_algorithm,
    )

    with open(filepath, "wb") as f:
        f.write(pem)


# --------------------------------------------------------------------------------------------


def save_public_key(public_key, filepath):
    """
    Save an RSA public key to a file.

    :param public_key: The RSA public key to save.
    :type public_key: rsa.RSAPublicKey
    :param filepath: Path where the public key will be saved.
    :type filepath: str
    """
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(filepath, "wb") as f:
        f.write(pem)


# --------------------------------------------------------------------------------------------


def is_private_key_encrypted(filepath):
    """
    Check if an RSA private key file is encrypted (password-protected).

    This function examines the PEM file headers to determine if the key
    is encrypted without attempting to load it.

    :param filepath: Path to the private key file.
    :type filepath: str
    :return: True if the key is encrypted, False otherwise.
    :rtype: bool
    """
    with open(filepath, "rb") as f:
        pem_data = f.read()

    try:
        pem_str = pem_data.decode("utf-8")
    except UnicodeDecodeError:
        return True

    if "BEGIN ENCRYPTED PRIVATE KEY" in pem_str:
        return True

    if "Proc-Type: 4,ENCRYPTED" in pem_str:
        return True

    return not ("BEGIN PRIVATE KEY" in pem_str or "BEGIN RSA PRIVATE KEY" in pem_str)


# --------------------------------------------------------------------------------------------


def load_private_key(filepath, password=None):
    """
    Load an RSA private key from a file.

    :param filepath: Path to the private key file.
    :type filepath: str
    :param password: Password to decrypt the private key (if encrypted).
    :type password: str or None
    :return: The loaded RSA private key.
    :rtype: rsa.RSAPrivateKey
    :raises ValueError: If the key is encrypted but no password was given, a password was
        given for a key that is not encrypted, or the password is wrong. A wrong password
        usually fails the padding check, but about 1 in 256 decrypts to garbage that fails
        key parsing instead, so that error also reports an incorrect password.
    """
    with open(filepath, "rb") as f:
        pem_data = f.read()

    password_bytes = password.encode("utf-8") if password else None

    try:
        private_key = serialization.load_pem_private_key(
            pem_data, password=password_bytes
        )
    except TypeError as e:
        if password_bytes is None:
            raise ValueError(
                "The private key is encrypted but no password was provided."
            ) from e
        raise ValueError("The private key is not encrypted; omit its password.") from e
    except ValueError as e:
        if password_bytes and b"ENCRYPTED" in pem_data:
            raise ValueError("Incorrect password for the private key.") from e
        raise

    return private_key


# --------------------------------------------------------------------------------------------


def load_public_key(filepath):
    """
    Load an RSA public key from a file.

    :param filepath: Path to the public key file.
    :type filepath: str
    :return: The loaded RSA public key.
    :rtype: rsa.RSAPublicKey
    """
    with open(filepath, "rb") as f:
        pem_data = f.read()

    public_key = serialization.load_pem_public_key(pem_data)

    return public_key


# --------------------------------------------------------------------------------------------


def generate_random_password(length=PASSWORD_LENGTH):
    """
    Generate a cryptographically secure random password.

    :param length: Length of the password in bytes (default: 32 bytes = 256 bits).
    :type length: int
    :return: Random password as a hex string.
    :rtype: str
    """
    return secrets.token_hex(length)


# --------------------------------------------------------------------------------------------


def encrypt_password_with_rsa(password, public_key):
    """
    Encrypt a password using RSA public key.

    :param password: The password to encrypt.
    :type password: str
    :param public_key: RSA public key for encryption.
    :type public_key: rsa.RSAPublicKey
    :return: Encrypted password as bytes.
    :rtype: bytes
    """
    encrypted = public_key.encrypt(
        password.encode("utf-8"),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return encrypted


# --------------------------------------------------------------------------------------------


def decrypt_password_with_rsa(encrypted_password, private_key):
    """
    Decrypt a password using RSA private key.

    :param encrypted_password: The encrypted password bytes.
    :type encrypted_password: bytes
    :param private_key: RSA private key for decryption.
    :type private_key: rsa.RSAPrivateKey
    :return: Decrypted password as a string.
    :rtype: str
    """
    decrypted = private_key.decrypt(
        encrypted_password,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return decrypted.decode("utf-8")


# --------------------------------------------------------------------------------------------


def check_png_output(output_path):
    """
    Refuse an output image that is not a PNG: lossy formats such as JPEG destroy hidden data.

    :param output_path: Path where the output image will be saved.
    :type output_path: str
    :raises ValueError: If output_path does not end in .png.
    """
    if not output_path.lower().endswith(".png"):
        raise ValueError(
            "The output image must be a .png file: lossy formats such as JPEG "
            "would destroy the hidden data"
        )


# --------------------------------------------------------------------------------------------


def encrypt_image(
    image_path, target_paths, output_path, password=None, rsa_public_key_path=None
):
    """
    Encrypt one or more files into an image using steganography (LSB method).

    This function supports two modes:
    1. Password mode: Uses a user-provided password directly
    2. RSA mode: Generates a random password and encrypts it with RSA public key

    :param image_path: Path to the source image file (PNG, JPG, JPEG).
    :type image_path: str
    :param target_paths: Path(s) to file(s) to encrypt and hide. Can be a string or list.
    :type target_paths: str or list[str]
    :param output_path: Path where the output image will be saved; must end in .png.
    :type output_path: str
    :param password: Password for encryption (password mode). Mutually exclusive with rsa_public_key_path.
    :type password: str or None
    :param rsa_public_key_path: Path to RSA public key file (RSA mode). Mutually exclusive with password.
    :type rsa_public_key_path: str or None
    :raises ValueError: If the image is too small for the files, output_path is not
        a .png file, or neither or both password and rsa_public_key_path are provided.
    """
    if (password is None and rsa_public_key_path is None) or (
        password is not None and rsa_public_key_path is not None
    ):
        raise ValueError(
            "Must provide either 'password' or 'rsa_public_key_path', but not both"
        )
    check_png_output(output_path)

    encrypted_password = None
    if rsa_public_key_path:
        public_key = load_public_key(rsa_public_key_path)
        password = generate_random_password()
        encrypted_password = encrypt_password_with_rsa(password, public_key)

    img = Image.open(image_path).convert("RGB")
    arr = np.array(img)
    flat = arr.flatten()

    with tempfile.TemporaryDirectory() as work_dir:
        tar_path = os.path.join(work_dir, "payload.tar")
        encrypted_path = os.path.join(work_dir, "payload.prnd")
        create_tar_archive(target_paths, tar_path)
        encrypt_file(tar_path, encrypted_path, password, encrypted_password)
        enc_len = os.path.getsize(encrypted_path)

        bits_needed = LENGTH_HEADER_BITS + enc_len * 8
        if bits_needed > flat.size:
            raise ValueError(
                f"Image too small for data: it can hold {format_size(flat.size // 8)}, "
                f"the encrypted files need {format_size(bits_needed // 8)}"
            )

        header = struct.pack(">I", enc_len)
        header_bits = np.unpackbits(np.frombuffer(header, dtype=np.uint8))
        flat[:LENGTH_HEADER_BITS] = (flat[:LENGTH_HEADER_BITS] & 0xFE) | header_bits

        bit_offset = LENGTH_HEADER_BITS
        with open(encrypted_path, "rb") as f:
            while chunk := f.read(CHUNK_SIZE):
                chunk_bits = np.unpackbits(np.frombuffer(chunk, dtype=np.uint8))
                chunk_end = bit_offset + len(chunk_bits)
                flat[bit_offset:chunk_end] = (
                    flat[bit_offset:chunk_end] & 0xFE
                ) | chunk_bits
                bit_offset = chunk_end

    final_img = Image.fromarray(flat.reshape(arr.shape), "RGB")
    final_img.save(output_path, "PNG")


# --------------------------------------------------------------------------------------------


def decrypt_image(
    image_path, output_dir, password=None, rsa_private_key_path=None, key_password=None
):
    """
    Decrypt and extract hidden files from an image.

    This function supports two modes:
    1. Password mode: Uses a user-provided password directly
    2. RSA mode: Decrypts the password using RSA private key

    :param image_path: Path to the image containing hidden data.
    :type image_path: str
    :param output_dir: Directory where extracted files will be saved.
    :type output_dir: str
    :param password: Password for decryption (password mode). Mutually exclusive with rsa_private_key_path.
    :type password: str or None
    :param rsa_private_key_path: Path to RSA private key file (RSA mode). Mutually exclusive with password.
    :type rsa_private_key_path: str or None
    :param key_password: Password to decrypt the RSA private key (if encrypted).
    :type key_password: str or None
    :return: Names of the extracted files.
    :rtype: list[str]
    :raises ValueError: If the image holds no hidden data, the password or key is
        wrong, or neither or both password and rsa_private_key_path are provided.
    """
    if (password is None and rsa_private_key_path is None) or (
        password is not None and rsa_private_key_path is not None
    ):
        raise ValueError(
            "Must provide either 'password' or 'rsa_private_key_path', but not both"
        )

    private_key = None
    if rsa_private_key_path:
        private_key = load_private_key(rsa_private_key_path, key_password)

    img = Image.open(image_path).convert("RGB")
    flat = np.array(img).flatten()

    header_bits = flat[:LENGTH_HEADER_BITS] & 1
    enc_len = struct.unpack(">I", np.packbits(header_bits))[0]
    fits_in_image = LENGTH_HEADER_BITS + enc_len * 8 <= flat.size
    if enc_len < SMALLEST_PAYLOAD_BYTES or not fits_in_image:
        raise ValueError("This image holds no pyRanoid data")

    with tempfile.TemporaryDirectory() as work_dir:
        encrypted_path = os.path.join(work_dir, "payload.prnd")
        tar_path = os.path.join(work_dir, "payload.tar")

        bit_offset = LENGTH_HEADER_BITS
        bytes_remaining = enc_len
        with open(encrypted_path, "wb") as f:
            while bytes_remaining > 0:
                chunk_bytes = min(CHUNK_SIZE, bytes_remaining)
                chunk_end = bit_offset + chunk_bytes * 8
                chunk_bits = flat[bit_offset:chunk_end] & 1
                f.write(np.packbits(chunk_bits).tobytes())
                bit_offset = chunk_end
                bytes_remaining -= chunk_bytes

        decrypt_file(
            encrypted_path, tar_path, password=password, private_key=private_key
        )
        extract_tar_archive(tar_path, output_dir)
        return get_tar_archive_files(tar_path)


# --------------------------------------------------------------------------------------------


def image_capacity(image_path, file_count=1):
    """
    Estimate how many bytes of files an image can hide, assuming they do not compress.

    Reads only the image header, so it is fast even for large images. The estimate keeps
    room for the worst case: RSA mode, zlib storing data it cannot compress in blocks of
    about 16 KB with a 5-byte header each, and a tar header and padding for every file.

    :param image_path: Path to the carrier image.
    :type image_path: str
    :param file_count: How many files will be hidden.
    :type file_count: int
    :return: Bytes of files that fit; files that compress well can be larger.
    :rtype: int
    """
    with Image.open(image_path) as image:
        width, height = image.size
    lsb_bytes = width * height * 3 // 8
    gzip_block_count = lsb_bytes // GZIP_BLOCK_BYTES + 1
    free_bytes = (
        lsb_bytes
        - LENGTH_HEADER_BITS // 8
        - RSA_PAYLOAD_FRAMING_BYTES
        - ARCHIVE_FRAMING_BYTES
        - gzip_block_count * GZIP_BLOCK_HEADER_BYTES
        - file_count * TAR_ENTRY_BYTES
    )
    return max(free_bytes, 0)


# --------------------------------------------------------------------------------------------


def format_size(num_bytes):
    """
    Format a byte count for people, e.g. 1536 -> "1.5 KB".

    :param num_bytes: Number of bytes.
    :type num_bytes: int
    :return: The size with a unit.
    :rtype: str
    """
    if num_bytes < 1024:
        return f"{num_bytes} bytes"
    if num_bytes < 1024**2:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / 1024**2:.1f} MB"


# --------------------------------------------------------------------------------------------


def create_tar_archive(source_files, tar_path):
    """
    Create a gzip-compressed tar archive containing one or more files.

    Reading uses tarfile's auto-detection, so images made before compression
    (plain tar) still decrypt.

    :param source_files: List of file paths to archive, or a single file path string.
    :type source_files: list[str] or str
    :param tar_path: Path of the tar archive to write.
    :type tar_path: str
    :raises ValueError: If two files share a name, since one would overwrite the other on extraction.
    """
    if isinstance(source_files, str):
        source_files = [source_files]

    arcnames = [os.path.basename(os.path.normpath(path)) for path in source_files]
    duplicate_names = sorted({name for name in arcnames if arcnames.count(name) > 1})
    if duplicate_names:
        raise ValueError(
            f"Files to hide must have different names: {', '.join(duplicate_names)}"
        )

    with tarfile.open(tar_path, "w:gz") as tar:
        for source_file, arcname in zip(source_files, arcnames):
            tar.add(source_file, arcname=arcname)


# --------------------------------------------------------------------------------------------


def get_tar_archive_files(archive_file):
    """
    Get all files from a tar archive.

    :param archive_file: Path to the tar archive file.
    :type archive_file: str
    :return: List of files in the archive.
    :rtype: list
    """
    with tarfile.open(archive_file, "r") as tar:
        return tar.getnames()


# --------------------------------------------------------------------------------------------


def extract_tar_archive(archive_file, output_directory):
    """
    Extract all files from a tar archive to the specified directory.

    :param archive_file: Path to the tar archive file.
    :type archive_file: str
    :param output_directory: Directory where files will be extracted.
    :type output_directory: str
    """
    with tarfile.open(archive_file, "r") as tar:
        tar.extractall(output_directory, filter="data")


# --------------------------------------------------------------------------------------------


def derive_key(password, salt):
    """
    Derive a cryptographic key from a password using Argon2id.

    Argon2id is a memory-hard key derivation function that is resistant to
    GPU cracking attacks and side-channel attacks. It's the winner of the
    Password Hashing Competition and is recommended for password-based key derivation.

    :param password: Password to derive key from.
    :type password: str
    :param salt: Cryptographic salt (should be SALT_SIZE bytes).
    :type salt: bytes
    :return: Derived key of KEY_SIZE bytes.
    :rtype: bytes
    """
    password_bytes = password.encode("utf-8")

    kdf = Argon2id(
        salt=salt,
        length=KEY_SIZE,
        iterations=ARGON2_TIME_COST,
        lanes=ARGON2_PARALLELISM,
        memory_cost=ARGON2_MEMORY_COST,
    )

    return kdf.derive(password_bytes)


# --------------------------------------------------------------------------------------------


def encrypt_file(input_path, output_path, password, encrypted_password):
    """
    Encrypt a file using AES-256-GCM with Argon2id.

    File format (RSA mode):
    - Encrypted password length (4 bytes) - non-zero value
    - Encrypted password (variable length)
    - Salt (32 bytes)
    - Nonce (12 bytes)
    - Encrypted data
    - Authentication tag (16 bytes)

    File format (Password mode):
    - Encrypted password length (4 bytes) - zero value (indicates password mode)
    - Salt (32 bytes)
    - Nonce (12 bytes)
    - Encrypted data
    - Authentication tag (16 bytes)

    :param input_path: Path to the file to encrypt.
    :type input_path: str
    :param output_path: Path to the file to write the encrypted data.
    :type output_path: str
    :param password: Password for encryption.
    :type password: str
    :param encrypted_password: RSA-encrypted password bytes (None for password mode).
    :type encrypted_password: bytes or None
    """
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    key = derive_key(password, salt)

    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
    encryptor = cipher.encryptor()

    with open(input_path, "rb") as input_file, open(output_path, "wb") as output_file:
        if encrypted_password:
            encrypted_password_len = len(encrypted_password)
            output_file.write(struct.pack(">I", encrypted_password_len))
            output_file.write(encrypted_password)
        else:
            output_file.write(struct.pack(">I", 0))

        output_file.write(salt)
        output_file.write(nonce)

        while chunk := input_file.read(CHUNK_SIZE):
            output_file.write(encryptor.update(chunk))

        output_file.write(encryptor.finalize())
        output_file.write(encryptor.tag)


# --------------------------------------------------------------------------------------------


def decrypt_file(input_path, output_path, password=None, private_key=None):
    """
    Decrypt a file using AES-256-GCM with Argon2id.

    Supports two modes:
    1. Password mode: Uses provided password directly
    2. RSA mode: Decrypts password using RSA private key

    File format (RSA mode):
    - Encrypted password length (4 bytes) - non-zero value
    - Encrypted password (variable length)
    - Salt (32 bytes)
    - Nonce (12 bytes)
    - Encrypted data
    - Authentication tag (16 bytes)

    File format (Password mode):
    - Encrypted password length (4 bytes) - zero value
    - Salt (32 bytes)
    - Nonce (12 bytes)
    - Encrypted data
    - Authentication tag (16 bytes)

    :param input_path: Path to the file to decrypt.
    :type input_path: str
    :param output_path: Path to the file to write the decrypted data.
    :type output_path: str
    :param password: Password for decryption (password mode).
    :type password: str or None
    :param private_key: RSA private key for decrypting the password (RSA mode).
    :type private_key: rsa.RSAPrivateKey or None
    """
    with open(input_path, "rb") as input_file:
        encrypted_password_len_bytes = input_file.read(PASSWORD_LENGTH_FIELD_BYTES)
        encrypted_password_len = struct.unpack(">I", encrypted_password_len_bytes)[0]

        if encrypted_password_len > 0:
            if not private_key:
                raise ValueError(
                    "File was encrypted with RSA mode but no private key provided"
                )
            encrypted_password = input_file.read(encrypted_password_len)
            try:
                password = decrypt_password_with_rsa(encrypted_password, private_key)
            except ValueError:
                raise ValueError(WRONG_SECRET_MESSAGE) from None
        else:
            if not password:
                raise ValueError(
                    "File was encrypted with password mode but no password provided"
                )

        salt = input_file.read(SALT_SIZE)
        nonce = input_file.read(NONCE_SIZE)

        input_file.seek(0, os.SEEK_END)
        file_size = input_file.tell()
        tag_pos = file_size - TAG_SIZE

        input_file.seek(tag_pos)
        tag = input_file.read(TAG_SIZE)

        key = derive_key(password, salt)
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()

        data_start = (
            PASSWORD_LENGTH_FIELD_BYTES
            + encrypted_password_len
            + SALT_SIZE
            + NONCE_SIZE
        )
        input_file.seek(data_start)
        remaining = tag_pos - data_start

        with open(output_path, "wb") as output_file:
            while remaining > 0:
                chunk = input_file.read(min(CHUNK_SIZE, remaining))
                remaining -= len(chunk)
                output_file.write(decryptor.update(chunk))

            try:
                output_file.write(decryptor.finalize())
            except InvalidTag:
                raise ValueError(WRONG_SECRET_MESSAGE) from None
