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

This module provides functions for encrypting files into images, videos or audio and
decrypting them back, using steganography (LSB - Least Significant Bit).
The files are packed into a gzip-compressed tar archive and encrypted before hiding.
A video is handled as a series of images: the hidden data fills one frame after another.
Audio is handled the same way, in chunks of 16-bit samples.
"""

import contextlib
import json
import math
import os
import secrets
import shutil
import struct
import subprocess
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
LENGTH_HEADER_BYTES = LENGTH_HEADER_BITS // 8
MAX_PAYLOAD_BYTES = 2**LENGTH_HEADER_BITS - 1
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

WRONG_SECRET_MESSAGE = "Wrong password or key, or the carrier file was modified"

VIDEO_EXTENSIONS = (".mkv", ".mp4", ".mov", ".m4v", ".webm", ".avi")
AUDIO_EXTENSIONS = (".wav", ".flac", ".mp3", ".m4a", ".aac", ".ogg", ".opus", ".aiff")
AUDIO_CHUNK_SAMPLES = 64 * 1024
FFMPEG = ["ffmpeg", "-nostdin", "-v", "error"]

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


def check_one_secret(password, key_path, key_parameter):
    """
    Refuse a call that gives neither or both of a password and an RSA key.

    :param password: The password argument.
    :type password: str or None
    :param key_path: The RSA key path argument.
    :type key_path: str or None
    :param key_parameter: The key argument's name, for the error message.
    :type key_parameter: str
    :raises ValueError: If neither or both are given.
    """
    if (password is None) == (key_path is None):
        raise ValueError(
            f"Must provide either 'password' or '{key_parameter}', but not both"
        )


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


def check_mkv_output(output_path):
    """
    Refuse an output video that is not .mkv, the container pyRanoid writes lossless video in.

    :param output_path: Path where the output video will be saved.
    :type output_path: str
    :raises ValueError: If output_path does not end in .mkv.
    """
    if not output_path.lower().endswith(".mkv"):
        raise ValueError(
            "The output video must be a .mkv file: pyRanoid saves it losslessly "
            "so the hidden data survives, and other formats would destroy it"
        )


# --------------------------------------------------------------------------------------------


def check_flac_output(output_path):
    """
    Refuse an output audio file that is not .flac, the lossless format pyRanoid writes audio in.

    :param output_path: Path where the output audio will be saved.
    :type output_path: str
    :raises ValueError: If output_path does not end in .flac.
    """
    if not output_path.lower().endswith(".flac"):
        raise ValueError(
            "The output audio must be a .flac file: pyRanoid saves it losslessly "
            "so the hidden data survives, and other formats would destroy it"
        )


# --------------------------------------------------------------------------------------------


def carrier_kind(path):
    """
    Tell what kind of carrier a file is by its extension.

    :param path: Path to the carrier file.
    :type path: str
    :return: "video", "audio" or "image".
    :rtype: str
    """
    lowered_path = path.lower()
    if lowered_path.endswith(VIDEO_EXTENSIONS):
        return "video"
    if lowered_path.endswith(AUDIO_EXTENSIONS):
        return "audio"
    return "image"


# --------------------------------------------------------------------------------------------


@contextlib.contextmanager
def encrypted_payload(target_paths, password, rsa_public_key_path, lsb_bytes, carrier):
    """
    Pack the files to hide into an archive, encrypt it, and open the result for reading.

    In RSA mode a random password encrypts the archive and the RSA public key encrypts
    that password.

    :param target_paths: Path(s) to file(s) to hide. Can be a string or list.
    :type target_paths: str or list[str]
    :param password: Password for encryption, or None in RSA mode.
    :type password: str or None
    :param rsa_public_key_path: Path to RSA public key file, or None in password mode.
    :type rsa_public_key_path: str or None
    :param lsb_bytes: Bytes the carrier's least significant bits hold, header included.
    :type lsb_bytes: int
    :param carrier: "image", "video" or "audio", for the error message.
    :type carrier: str
    :return: Context manager giving the open encrypted file and its size in bytes.
    :raises ValueError: If the encrypted files do not fit in the carrier.
    """
    encrypted_password = None
    if rsa_public_key_path:
        public_key = load_public_key(rsa_public_key_path)
        password = generate_random_password()
        encrypted_password = encrypt_password_with_rsa(password, public_key)

    with tempfile.TemporaryDirectory() as work_dir:
        tar_path = os.path.join(work_dir, "payload.tar")
        encrypted_path = os.path.join(work_dir, "payload.prnd")
        create_tar_archive(target_paths, tar_path)
        encrypt_file(tar_path, encrypted_path, password, encrypted_password)
        payload_size = os.path.getsize(encrypted_path)

        bytes_needed = LENGTH_HEADER_BYTES + payload_size
        if bytes_needed > lsb_bytes:
            raise ValueError(
                f"{carrier.capitalize()} too small for data: it can hold "
                f"{format_size(lsb_bytes)}, the encrypted files need {format_size(bytes_needed)}"
            )

        with open(encrypted_path, "rb") as payload_file:
            yield payload_file, payload_size


# --------------------------------------------------------------------------------------------


def with_lowest_bits(values, bits):
    """
    Replace the lowest bit of each value, for 8-bit pixels and 16-bit samples alike.

    :param values: Pixel bytes or audio samples.
    :type values: numpy.ndarray
    :param bits: One 0 or 1 for each value.
    :type bits: numpy.ndarray
    :return: The values with their lowest bits replaced.
    :rtype: numpy.ndarray
    """
    return (values >> 1 << 1) | bits


# --------------------------------------------------------------------------------------------


def hide_in_frame(frame, payload_file, bit_offset):
    """
    Write payload bytes into a frame's least significant bits, from bit_offset on,
    until the frame is full or the payload ends.

    :param frame: Flat array of the frame's RGB bytes or audio samples; changed in place.
    :type frame: numpy.ndarray
    :param payload_file: The payload, open for reading at the next byte to hide.
    :type payload_file: io.BufferedReader
    :param bit_offset: Index of the first byte of frame to use.
    :type bit_offset: int
    """
    free_bytes = (frame.size - bit_offset) // 8
    while free_bytes > 0:
        chunk = payload_file.read(min(CHUNK_SIZE, free_bytes))
        if not chunk:
            return
        chunk_bits = np.unpackbits(np.frombuffer(chunk, dtype=np.uint8))
        chunk_end = bit_offset + len(chunk_bits)
        frame[bit_offset:chunk_end] = with_lowest_bits(
            frame[bit_offset:chunk_end], chunk_bits
        )
        bit_offset = chunk_end
        free_bytes -= len(chunk)


# --------------------------------------------------------------------------------------------


def read_from_frame(frame, payload_file, byte_count, bit_offset):
    """
    Copy up to byte_count hidden bytes out of a frame's least significant bits,
    from bit_offset on, to payload_file.

    :param frame: Flat array of the frame's RGB bytes or audio samples.
    :type frame: numpy.ndarray
    :param payload_file: File the hidden bytes are appended to.
    :type payload_file: io.BufferedWriter
    :param byte_count: How many bytes are still hidden.
    :type byte_count: int
    :param bit_offset: Index of the first byte of frame to read.
    :type bit_offset: int
    :return: How many bytes were copied.
    :rtype: int
    """
    bytes_to_copy = min(byte_count, (frame.size - bit_offset) // 8)
    bytes_copied = 0
    while bytes_copied < bytes_to_copy:
        chunk_bytes = min(CHUNK_SIZE, bytes_to_copy - bytes_copied)
        chunk_end = bit_offset + chunk_bytes * 8
        chunk_bits = frame[bit_offset:chunk_end] & 1
        payload_file.write(np.packbits(chunk_bits).tobytes())
        bit_offset = chunk_end
        bytes_copied += chunk_bytes
    return bytes_copied


# --------------------------------------------------------------------------------------------


def ignore_progress(fraction):
    """
    Ignore a progress update, for callers that do not track progress.

    :param fraction: How much of the work is done, from 0 to 1.
    :type fraction: float
    """


# --------------------------------------------------------------------------------------------


def hide_payload(frames, payload_file, payload_size, frame_count, on_progress):
    """
    Hide a payload in the least significant bits of a carrier's frames, yielding each frame.

    The first frame starts with the payload size as a 32-bit header, and the payload fills
    one frame after another. Frames past the end of the payload come back unchanged.
    An image is a carrier with one frame, and audio's frames are chunks of samples.

    :param frames: Flat, writable arrays of each frame's RGB bytes or audio samples.
    :type frames: Iterable[numpy.ndarray]
    :param payload_file: The payload, open for reading from its start.
    :type payload_file: io.BufferedReader
    :param payload_size: Size of the payload in bytes.
    :type payload_size: int
    :param frame_count: How many frames the carrier has.
    :type frame_count: int
    :param on_progress: Called with the fraction of frames done, after each frame is used.
    :type on_progress: callable
    :return: Generator of the frames, changed in place.
    :rtype: Iterator[numpy.ndarray]
    :raises ValueError: If the frames end before the payload does.
    """
    frames = iter(frames)
    first_frame = next(frames)
    header = struct.pack(">I", payload_size)
    header_bits = np.unpackbits(np.frombuffer(header, dtype=np.uint8))
    first_frame[:LENGTH_HEADER_BITS] = with_lowest_bits(
        first_frame[:LENGTH_HEADER_BITS], header_bits
    )
    hide_in_frame(first_frame, payload_file, LENGTH_HEADER_BITS)
    yield first_frame
    on_progress(1 / frame_count)

    for frame_number, frame in enumerate(frames, start=2):
        hide_in_frame(frame, payload_file, bit_offset=0)
        yield frame
        on_progress(frame_number / frame_count)

    if payload_file.tell() < payload_size:
        raise ValueError("The carrier ended before all the files were hidden")


# --------------------------------------------------------------------------------------------


def read_payload(frames, payload_file, lsb_bytes, carrier, on_progress):
    """
    Copy a payload that hide_payload hid out of a carrier's frames into payload_file.

    :param frames: Flat arrays of each frame's RGB bytes or audio samples.
    :type frames: Iterable[numpy.ndarray]
    :param payload_file: File the payload is written to.
    :type payload_file: io.BufferedWriter
    :param lsb_bytes: Bytes the carrier's least significant bits hold, header included.
    :type lsb_bytes: int
    :param carrier: "image", "video" or "audio", for the error message.
    :type carrier: str
    :param on_progress: Called with the fraction of the payload read, after each frame.
    :type on_progress: callable
    :raises ValueError: If the header does not give a payload size that fits the carrier.
    """
    frames = iter(frames)
    first_frame = next(frames, None)
    if first_frame is None:
        raise ValueError(f"This {carrier} holds no pyRanoid data")
    header_bits = first_frame[:LENGTH_HEADER_BITS] & 1
    payload_size = struct.unpack(">I", np.packbits(header_bits))[0]
    fits_in_carrier = LENGTH_HEADER_BYTES + payload_size <= lsb_bytes
    if payload_size < SMALLEST_PAYLOAD_BYTES or not fits_in_carrier:
        raise ValueError(f"This {carrier} holds no pyRanoid data")

    bytes_remaining = payload_size - read_from_frame(
        first_frame, payload_file, payload_size, LENGTH_HEADER_BITS
    )
    on_progress(1 - bytes_remaining / payload_size)
    for frame in frames:
        if bytes_remaining == 0:
            return
        bytes_remaining -= read_from_frame(
            frame, payload_file, bytes_remaining, bit_offset=0
        )
        on_progress(1 - bytes_remaining / payload_size)


# --------------------------------------------------------------------------------------------


def extract_files(
    frames, lsb_bytes, carrier, output_dir, password, private_key, on_progress
):
    """
    Read the encrypted archive hidden in a carrier's frames, decrypt it and extract its files.

    :param frames: Flat arrays of each frame's RGB bytes or audio samples.
    :type frames: Iterable[numpy.ndarray]
    :param lsb_bytes: Bytes the carrier's least significant bits hold, header included.
    :type lsb_bytes: int
    :param carrier: "image", "video" or "audio", for the error message.
    :type carrier: str
    :param output_dir: Directory where extracted files will be saved.
    :type output_dir: str
    :param password: Password for decryption, or None in RSA mode.
    :type password: str or None
    :param private_key: RSA private key, or None in password mode.
    :type private_key: rsa.RSAPrivateKey or None
    :param on_progress: Called with the fraction of the hidden data read so far.
    :type on_progress: callable
    :return: Names of the extracted files.
    :rtype: list[str]
    """
    with tempfile.TemporaryDirectory() as work_dir:
        encrypted_path = os.path.join(work_dir, "payload.prnd")
        tar_path = os.path.join(work_dir, "payload.tar")
        with open(encrypted_path, "wb") as encrypted_file:
            read_payload(frames, encrypted_file, lsb_bytes, carrier, on_progress)

        decrypt_file(
            encrypted_path, tar_path, password=password, private_key=private_key
        )
        extract_tar_archive(tar_path, output_dir)
        return get_tar_archive_files(tar_path)


# --------------------------------------------------------------------------------------------


def encrypt_image(
    image_path,
    target_paths,
    output_path,
    password=None,
    rsa_public_key_path=None,
    on_progress=ignore_progress,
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
    :param on_progress: Called with the fraction done (0 to 1) as the work goes on.
    :type on_progress: callable
    :raises ValueError: If the image is too small for the files, output_path is not
        a .png file, or neither or both password and rsa_public_key_path are provided.
    """
    check_one_secret(password, rsa_public_key_path, "rsa_public_key_path")
    check_png_output(output_path)

    img = Image.open(image_path).convert("RGB")
    arr = np.array(img)
    flat = arr.flatten()

    with encrypted_payload(
        target_paths,
        password,
        rsa_public_key_path,
        lsb_bytes=flat.size // 8,
        carrier="image",
    ) as (payload_file, payload_size):
        hidden_frames = hide_payload(
            [flat], payload_file, payload_size, frame_count=1, on_progress=on_progress
        )
        for frame in hidden_frames:
            final_img = Image.fromarray(frame.reshape(arr.shape), "RGB")
            final_img.save(output_path, "PNG")


# --------------------------------------------------------------------------------------------


def decrypt_image(
    image_path,
    output_dir,
    password=None,
    rsa_private_key_path=None,
    key_password=None,
    on_progress=ignore_progress,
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
    :param on_progress: Called with the fraction done (0 to 1) as the work goes on.
    :type on_progress: callable
    :return: Names of the extracted files.
    :rtype: list[str]
    :raises ValueError: If the image holds no hidden data, the password or key is
        wrong, or neither or both password and rsa_private_key_path are provided.
    """
    check_one_secret(password, rsa_private_key_path, "rsa_private_key_path")

    private_key = None
    if rsa_private_key_path:
        private_key = load_private_key(rsa_private_key_path, key_password)

    img = Image.open(image_path).convert("RGB")
    flat = np.array(img).flatten()

    return extract_files(
        [flat],
        lsb_bytes=flat.size // 8,
        carrier="image",
        output_dir=output_dir,
        password=password,
        private_key=private_key,
        on_progress=on_progress,
    )


# --------------------------------------------------------------------------------------------


def video_info(video_path):
    """
    Read the frame size, frame rate and frame count of a video's first video stream.

    The size is the one frames decode to: a video recorded sideways, as phones do,
    decodes upright, so its width and height are swapped.

    :param video_path: Path to the video.
    :type video_path: str
    :return: Tuple of (width, height, frame_rate, frame_count); frame_rate is
        ffprobe's fraction, such as "30000/1001".
    :rtype: tuple[int, int, str, int]
    :raises ValueError: If FFmpeg is not installed or the file has no readable video.
    """
    probe = [
        "ffprobe", "-v", "error", "-select_streams", "v:0", "-count_packets",
        "-show_entries",
        "stream=width,height,avg_frame_rate,nb_read_packets:stream_side_data=rotation",
        "-of", "json", f"file:{video_path}",
    ]  # fmt: skip
    try:
        result = subprocess.run(probe, check=False, capture_output=True, text=True)
    except FileNotFoundError:
        raise ValueError("Videos need FFmpeg: install it and try again") from None
    if result.returncode != 0:
        raise ValueError(f"Cannot read the video: {result.stderr.strip()}")

    streams = json.loads(result.stdout)["streams"]
    if not streams:
        raise ValueError("The file holds no video")

    stream = streams[0]
    width, height = stream["width"], stream["height"]
    rotations = [entry.get("rotation", 0) for entry in stream.get("side_data_list", [])]
    if any(rotation % 180 == 90 for rotation in rotations):
        width, height = height, width
    return width, height, stream["avg_frame_rate"], int(stream["nb_read_packets"])


# --------------------------------------------------------------------------------------------


def video_lsb_bytes(width, height, frame_count):
    """
    Return how many bytes a video's least significant bits hold, header included.

    Each frame holds whole bytes, and the 32-bit header caps the payload at 4 GB.

    :param width: Frame width in pixels.
    :type width: int
    :param height: Frame height in pixels.
    :type height: int
    :param frame_count: Number of frames.
    :type frame_count: int
    :return: Bytes the video can hold.
    :rtype: int
    """
    lsb_bytes = frame_count * (width * height * 3 // 8)
    return min(lsb_bytes, LENGTH_HEADER_BYTES + MAX_PAYLOAD_BYTES)


# --------------------------------------------------------------------------------------------


def check_ffmpeg(process, log_file):
    """
    Raise FFmpeg's own error message if an FFmpeg process failed.

    :param process: The finished FFmpeg process.
    :type process: subprocess.Popen
    :param log_file: File that holds the process's error output.
    :type log_file: io.BufferedRandom
    :raises ValueError: If the process exited with an error.
    """
    if process.returncode != 0:
        log_file.seek(0)
        log = log_file.read().decode(errors="replace").strip()
        raise ValueError(f"FFmpeg failed: {log}")


# --------------------------------------------------------------------------------------------


def encode_to_file(encode_options, frames, output_path):
    """
    Pipe frames into FFmpeg and save what it encodes at output_path.

    FFmpeg writes into a temporary folder, and the file moves to output_path only once it
    is complete, so a failed encode leaves nothing behind. If FFmpeg stops early, its own
    error is raised. If the move itself fails partway, a partly written new file is removed;
    a file that was already at output_path is never removed, but may be left partly
    overwritten. The move copies only the contents, not the temporary file's permissions,
    which drives such as FAT USB sticks refuse.

    :param encode_options: FFmpeg options that read the frames from stdin and choose the
        codecs; the output file is added after them.
    :type encode_options: list[str]
    :param frames: Arrays to write to FFmpeg's stdin, in order.
    :type frames: Iterable[numpy.ndarray]
    :param output_path: Path of the file to write; its extension picks the container.
    :type output_path: str
    :raises ValueError: If FFmpeg fails.
    """
    with (
        tempfile.TemporaryDirectory() as work_dir,
        tempfile.TemporaryFile() as log_file,
    ):
        unfinished_output_path = os.path.join(work_dir, os.path.basename(output_path))
        encode = [*FFMPEG, *encode_options, f"file:{unfinished_output_path}"]
        with (
            contextlib.suppress(BrokenPipeError),
            subprocess.Popen(encode, stdin=subprocess.PIPE, stderr=log_file) as encoder,
        ):
            for frame in frames:
                encoder.stdin.write(frame)
        check_ffmpeg(encoder, log_file)

        is_new_file = not os.path.exists(output_path)
        try:
            shutil.move(
                unfinished_output_path, output_path, copy_function=shutil.copyfile
            )
        except OSError:
            if is_new_file:
                with contextlib.suppress(FileNotFoundError):
                    os.remove(output_path)
            raise


# --------------------------------------------------------------------------------------------


def read_frames(video_path, width, height):
    """
    Decode a video with FFmpeg and yield each frame as a flat, writable array of RGB bytes.

    Every decoded frame comes out exactly once, never dropped or repeated to fit a frame
    rate, so the hidden bits stay in order.

    :param video_path: Path to the video.
    :type video_path: str
    :param width: Frame width in pixels, as video_info gives it.
    :type width: int
    :param height: Frame height in pixels, as video_info gives it.
    :type height: int
    :return: Generator of the frames.
    :rtype: Iterator[numpy.ndarray]
    :raises ValueError: If FFmpeg cannot decode the video.
    """
    decode = [
        *FFMPEG, "-i", f"file:{video_path}", "-map", "0:v:0",
        "-fps_mode", "passthrough", "-f", "rawvideo", "-pix_fmt", "rgb24", "-",
    ]  # fmt: skip
    frame_size = width * height * 3
    with tempfile.TemporaryFile() as log_file:
        with subprocess.Popen(
            decode, stdout=subprocess.PIPE, stderr=log_file
        ) as decoder:
            while True:
                frame = bytearray(frame_size)
                if decoder.stdout.readinto(frame) < frame_size:
                    break
                yield np.frombuffer(frame, dtype=np.uint8)
        check_ffmpeg(decoder, log_file)


# --------------------------------------------------------------------------------------------


def encrypt_video(
    video_path,
    target_paths,
    output_path,
    password=None,
    rsa_public_key_path=None,
    on_progress=ignore_progress,
):
    """
    Encrypt one or more files into a video's frames, like encrypt_image does for an image.

    Needs FFmpeg. The output is a lossless FFV1 video in a .mkv file, with the original's
    audio. Re-encoding it, as video sites and messengers do, destroys the hidden data.
    A failure leaves nothing behind at output_path.

    :param video_path: Path to the source video.
    :type video_path: str
    :param target_paths: Path(s) to file(s) to encrypt and hide. Can be a string or list.
    :type target_paths: str or list[str]
    :param output_path: Path where the output video will be saved; must end in .mkv.
    :type output_path: str
    :param password: Password for encryption (password mode). Mutually exclusive with rsa_public_key_path.
    :type password: str or None
    :param rsa_public_key_path: Path to RSA public key file (RSA mode). Mutually exclusive with password.
    :type rsa_public_key_path: str or None
    :param on_progress: Called with the fraction of frames done (0 to 1) after each frame.
    :type on_progress: callable
    :raises ValueError: If the video is too small for the files, output_path is not
        a .mkv file, FFmpeg fails, or neither or both password and rsa_public_key_path
        are provided.
    """
    check_one_secret(password, rsa_public_key_path, "rsa_public_key_path")
    check_mkv_output(output_path)

    width, height, frame_rate, frame_count = video_info(video_path)
    encode_options = [
        "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{width}x{height}",
        "-r", frame_rate, "-i", "-",
        "-i", f"file:{video_path}",
        "-map", "0:v", "-map", "1:a?", "-fps_mode", "passthrough",
        "-c:v", "ffv1", "-level", "3", "-c:a", "copy",
    ]  # fmt: skip
    with encrypted_payload(
        target_paths,
        password,
        rsa_public_key_path,
        lsb_bytes=video_lsb_bytes(width, height, frame_count),
        carrier="video",
    ) as (payload_file, payload_size):
        frames = read_frames(video_path, width, height)
        hidden_frames = hide_payload(
            frames, payload_file, payload_size, frame_count, on_progress
        )
        encode_to_file(encode_options, hidden_frames, output_path)


# --------------------------------------------------------------------------------------------


def decrypt_video(
    video_path,
    output_dir,
    password=None,
    rsa_private_key_path=None,
    key_password=None,
    on_progress=ignore_progress,
):
    """
    Decrypt and extract hidden files from a video made by encrypt_video.

    :param video_path: Path to the video containing hidden data.
    :type video_path: str
    :param output_dir: Directory where extracted files will be saved.
    :type output_dir: str
    :param password: Password for decryption (password mode). Mutually exclusive with rsa_private_key_path.
    :type password: str or None
    :param rsa_private_key_path: Path to RSA private key file (RSA mode). Mutually exclusive with password.
    :type rsa_private_key_path: str or None
    :param key_password: Password to decrypt the RSA private key (if encrypted).
    :type key_password: str or None
    :param on_progress: Called with the fraction of the hidden data read (0 to 1).
    :type on_progress: callable
    :return: Names of the extracted files.
    :rtype: list[str]
    :raises ValueError: If the video holds no hidden data, the password or key is
        wrong, FFmpeg fails, or neither or both password and rsa_private_key_path
        are provided.
    """
    check_one_secret(password, rsa_private_key_path, "rsa_private_key_path")

    private_key = None
    if rsa_private_key_path:
        private_key = load_private_key(rsa_private_key_path, key_password)

    width, height, _, frame_count = video_info(video_path)
    return extract_files(
        read_frames(video_path, width, height),
        lsb_bytes=video_lsb_bytes(width, height, frame_count),
        carrier="video",
        output_dir=output_dir,
        password=password,
        private_key=private_key,
        on_progress=on_progress,
    )


# --------------------------------------------------------------------------------------------


def read_samples(audio_path):
    """
    Decode a file's first audio stream with FFmpeg and yield it in chunks of 16-bit samples.

    Channels are interleaved. Each chunk is a flat, writable array of AUDIO_CHUNK_SAMPLES
    samples, and the last one may be shorter. AUDIO_CHUNK_SAMPLES is a multiple of 8, so
    every chunk but the last holds whole bytes.

    :param audio_path: Path to the audio.
    :type audio_path: str
    :return: Generator of the chunks.
    :rtype: Iterator[numpy.ndarray]
    :raises ValueError: If FFmpeg cannot decode the audio.
    """
    decode = [*FFMPEG, "-i", f"file:{audio_path}", "-map", "0:a:0", "-f", "s16le", "-"]
    with tempfile.TemporaryFile() as log_file:
        with subprocess.Popen(
            decode, stdout=subprocess.PIPE, stderr=log_file
        ) as decoder:
            while True:
                chunk = bytearray(AUDIO_CHUNK_SAMPLES * 2)
                byte_count = decoder.stdout.readinto(chunk)
                if byte_count == 0:
                    break
                yield np.frombuffer(chunk, dtype="<i2", count=byte_count // 2)
        check_ffmpeg(decoder, log_file)


# --------------------------------------------------------------------------------------------


def audio_info(audio_path):
    """
    Read the sample rate, channel count and sample count of a file's first audio stream.

    The samples are counted by decoding the audio, which is fast: for MP3 and Opus the
    duration in the file is an estimate and would over-promise the capacity.

    :param audio_path: Path to the audio.
    :type audio_path: str
    :return: Tuple of (sample_rate, channels, sample_count); sample_count counts every
        channel's samples.
    :rtype: tuple[int, int, int]
    :raises ValueError: If FFmpeg is not installed or the file has no readable audio.
    """
    probe = [
        "ffprobe", "-v", "error", "-select_streams", "a:0",
        "-show_entries", "stream=sample_rate,channels", "-of", "json", f"file:{audio_path}",
    ]  # fmt: skip
    try:
        result = subprocess.run(probe, check=False, capture_output=True, text=True)
    except FileNotFoundError:
        raise ValueError("Audio needs FFmpeg: install it and try again") from None
    if result.returncode != 0:
        raise ValueError(f"Cannot read the audio: {result.stderr.strip()}")

    streams = json.loads(result.stdout)["streams"]
    if not streams:
        raise ValueError("The file holds no audio")

    sample_count = sum(chunk.size for chunk in read_samples(audio_path))
    return int(streams[0]["sample_rate"]), streams[0]["channels"], sample_count


# --------------------------------------------------------------------------------------------


def audio_lsb_bytes(sample_count):
    """
    Return how many bytes audio's least significant bits hold, header included: one bit
    per sample.

    :param sample_count: Number of samples, every channel's counted.
    :type sample_count: int
    :return: Bytes the audio can hold.
    :rtype: int
    """
    return min(sample_count // 8, LENGTH_HEADER_BYTES + MAX_PAYLOAD_BYTES)


# --------------------------------------------------------------------------------------------


def encrypt_audio(
    audio_path,
    target_paths,
    output_path,
    password=None,
    rsa_public_key_path=None,
    on_progress=ignore_progress,
):
    """
    Encrypt one or more files into audio samples, like encrypt_image does for an image.

    Needs FFmpeg. The output is a lossless 16-bit .flac file with the original's sample rate
    and channels; only the lowest bit of each sample changes, which cannot be heard.
    Converting it to a lossy format such as MP3 destroys the hidden data. A failure leaves
    nothing behind at output_path.

    :param audio_path: Path to the source audio.
    :type audio_path: str
    :param target_paths: Path(s) to file(s) to encrypt and hide. Can be a string or list.
    :type target_paths: str or list[str]
    :param output_path: Path where the output audio will be saved; must end in .flac.
    :type output_path: str
    :param password: Password for encryption (password mode). Mutually exclusive with rsa_public_key_path.
    :type password: str or None
    :param rsa_public_key_path: Path to RSA public key file (RSA mode). Mutually exclusive with password.
    :type rsa_public_key_path: str or None
    :param on_progress: Called with the fraction of chunks done (0 to 1) after each chunk.
    :type on_progress: callable
    :raises ValueError: If the audio is too small for the files, output_path is not
        a .flac file, FFmpeg fails, or neither or both password and rsa_public_key_path
        are provided.
    """
    check_one_secret(password, rsa_public_key_path, "rsa_public_key_path")
    check_flac_output(output_path)

    sample_rate, channels, sample_count = audio_info(audio_path)
    chunk_count = math.ceil(sample_count / AUDIO_CHUNK_SAMPLES)
    encode_options = [
        "-f", "s16le", "-ar", str(sample_rate), "-ac", str(channels), "-i", "-",
        "-c:a", "flac",
    ]  # fmt: skip
    with encrypted_payload(
        target_paths,
        password,
        rsa_public_key_path,
        lsb_bytes=audio_lsb_bytes(sample_count),
        carrier="audio",
    ) as (payload_file, payload_size):
        hidden_chunks = hide_payload(
            read_samples(audio_path),
            payload_file,
            payload_size,
            chunk_count,
            on_progress,
        )
        encode_to_file(encode_options, hidden_chunks, output_path)


# --------------------------------------------------------------------------------------------


def decrypt_audio(
    audio_path,
    output_dir,
    password=None,
    rsa_private_key_path=None,
    key_password=None,
    on_progress=ignore_progress,
):
    """
    Decrypt and extract hidden files from audio made by encrypt_audio.

    :param audio_path: Path to the audio containing hidden data.
    :type audio_path: str
    :param output_dir: Directory where extracted files will be saved.
    :type output_dir: str
    :param password: Password for decryption (password mode). Mutually exclusive with rsa_private_key_path.
    :type password: str or None
    :param rsa_private_key_path: Path to RSA private key file (RSA mode). Mutually exclusive with password.
    :type rsa_private_key_path: str or None
    :param key_password: Password to decrypt the RSA private key (if encrypted).
    :type key_password: str or None
    :param on_progress: Called with the fraction of the hidden data read (0 to 1).
    :type on_progress: callable
    :return: Names of the extracted files.
    :rtype: list[str]
    :raises ValueError: If the audio holds no hidden data, the password or key is
        wrong, FFmpeg fails, or neither or both password and rsa_private_key_path
        are provided.
    """
    check_one_secret(password, rsa_private_key_path, "rsa_private_key_path")

    private_key = None
    if rsa_private_key_path:
        private_key = load_private_key(rsa_private_key_path, key_password)

    _, _, sample_count = audio_info(audio_path)
    return extract_files(
        read_samples(audio_path),
        lsb_bytes=audio_lsb_bytes(sample_count),
        carrier="audio",
        output_dir=output_dir,
        password=password,
        private_key=private_key,
        on_progress=on_progress,
    )


# --------------------------------------------------------------------------------------------


def file_capacity(lsb_bytes, file_count=1):
    """
    Estimate how many bytes of files fit in a carrier's least significant bits,
    assuming they do not compress.

    The estimate keeps room for the worst case: RSA mode, zlib storing data it cannot
    compress in blocks of about 16 KB with a 5-byte header each, and a tar header and
    padding for every file.

    :param lsb_bytes: Bytes the carrier's least significant bits hold, header included.
    :type lsb_bytes: int
    :param file_count: How many files will be hidden.
    :type file_count: int
    :return: Bytes of files that fit; files that compress well can be larger.
    :rtype: int
    """
    gzip_block_count = lsb_bytes // GZIP_BLOCK_BYTES + 1
    free_bytes = (
        lsb_bytes
        - LENGTH_HEADER_BYTES
        - RSA_PAYLOAD_FRAMING_BYTES
        - ARCHIVE_FRAMING_BYTES
        - gzip_block_count * GZIP_BLOCK_HEADER_BYTES
        - file_count * TAR_ENTRY_BYTES
    )
    return max(free_bytes, 0)


# --------------------------------------------------------------------------------------------


def carrier_lsb_bytes(carrier_path):
    """
    Return how many bytes an image's, a video's or audio's least significant bits hold,
    header included.

    For an image it reads only the header, so it is fast even for large images. Video and
    audio need FFmpeg. A video's packets are read without decoding them, which takes about
    as long as reading the file, and audio is decoded, about a second for 20 minutes.

    :param carrier_path: Path to the carrier image, video or audio.
    :type carrier_path: str
    :return: Bytes the carrier can hold; pass them to file_capacity.
    :rtype: int
    """
    kind = carrier_kind(carrier_path)
    if kind == "video":
        width, height, _, frame_count = video_info(carrier_path)
        return video_lsb_bytes(width, height, frame_count)
    if kind == "audio":
        _, _, sample_count = audio_info(carrier_path)
        return audio_lsb_bytes(sample_count)

    with Image.open(carrier_path) as image:
        width, height = image.size
    return width * height * 3 // 8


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
