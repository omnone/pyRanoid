"""
Unit tests for pyRanoid utils module.

Tests all utility functions including:
- Cryptographic functions
- Tar archive operations
"""

import os
import sys
import tarfile

import pytest
from PIL import Image

test_dir = os.path.dirname(__file__)
src_dir = "../../"
sys.path.insert(0, os.path.abspath(os.path.join(test_dir, src_dir)))

from pyRanoid import utils


class TestTarArchiveFunctions:
    """Test tar archive creation and extraction."""

    def test_create_tar_archive(self, test_text_file, temp_dir):
        """Test creating a tar archive."""
        archive_path = os.path.join(temp_dir, "test_archive.tar")
        utils.create_tar_archive(test_text_file, archive_path)

        with tarfile.open(archive_path, "r") as tar:
            assert os.path.basename(test_text_file) in tar.getnames()

    def test_create_tar_archive_rejects_duplicate_names(self, test_text_file, temp_dir):
        """Two files with the same name would overwrite each other on extraction."""
        other_dir = os.path.join(temp_dir, "other")
        os.makedirs(other_dir)
        same_name_file = os.path.join(other_dir, os.path.basename(test_text_file))
        with open(same_name_file, "w") as f:
            f.write("different content")

        with pytest.raises(ValueError, match="different names: test_file.txt"):
            utils.create_tar_archive(
                [test_text_file, same_name_file], os.path.join(temp_dir, "dup.tar")
            )

    def test_get_tar_archive_files(self, test_text_file, temp_dir):
        """Test getting files from a tar archive."""
        archive_path = os.path.join(temp_dir, "test_file.tar")
        utils.create_tar_archive(test_text_file, archive_path)

        files = utils.get_tar_archive_files(archive_path)

        assert isinstance(files, list)
        assert os.path.basename(test_text_file) in files

    def test_extract_tar_archive(self, test_text_file, temp_dir):
        """Test extracting a tar archive."""
        archive_path = os.path.join(temp_dir, "extracted_file.tar")
        utils.create_tar_archive(test_text_file, archive_path)

        output_dir = os.path.join(temp_dir, "extracted")
        os.makedirs(output_dir, exist_ok=True)

        utils.extract_tar_archive(archive_path, output_dir)

        extracted_file = os.path.join(output_dir, os.path.basename(test_text_file))
        with (
            open(test_text_file, "r") as original,
            open(extracted_file, "r") as extracted,
        ):
            assert original.read() == extracted.read()


class TestRSAFunctions:
    """Test RSA key generation and encryption/decryption functions."""

    def test_generate_rsa_keypair(self):
        """Test RSA key pair generation."""
        private_key, public_key = utils.generate_rsa_keypair()

        assert private_key is not None
        assert public_key is not None
        assert private_key.key_size == utils.RSA_KEY_SIZE

    def test_save_and_load_private_key(self, temp_dir):
        """Test saving and loading RSA private key without password."""
        private_key, _ = utils.generate_rsa_keypair()
        key_path = os.path.join(temp_dir, "private_key.pem")

        utils.save_private_key(private_key, key_path)
        assert os.path.exists(key_path)

        loaded_key = utils.load_private_key(key_path)
        assert loaded_key is not None
        assert loaded_key.key_size == private_key.key_size

    def test_save_and_load_private_key_with_password(self, temp_dir):
        """Test saving and loading RSA private key with password."""
        private_key, _ = utils.generate_rsa_keypair()
        key_path = os.path.join(temp_dir, "private_key_encrypted.pem")
        password = "SecureKeyPassword123!"

        utils.save_private_key(private_key, key_path, password)
        assert os.path.exists(key_path)

        loaded_key = utils.load_private_key(key_path, password)
        assert loaded_key is not None
        assert loaded_key.key_size == private_key.key_size

    def test_save_and_load_public_key(self, temp_dir):
        """Test saving and loading RSA public key."""
        _, public_key = utils.generate_rsa_keypair()
        key_path = os.path.join(temp_dir, "public_key.pem")

        utils.save_public_key(public_key, key_path)
        assert os.path.exists(key_path)

        loaded_key = utils.load_public_key(key_path)
        assert loaded_key is not None
        assert loaded_key.key_size == public_key.key_size

    def test_generate_random_password(self):
        """Test random password generation."""
        password1 = utils.generate_random_password()
        password2 = utils.generate_random_password()

        assert isinstance(password1, str)
        assert isinstance(password2, str)
        assert (
            len(password1) == utils.PASSWORD_LENGTH * 2
        )  # Hex encoding doubles length
        assert password1 != password2

    def test_encrypt_decrypt_password_with_rsa(self):
        """Test RSA password encryption and decryption."""
        private_key, public_key = utils.generate_rsa_keypair()
        original_password = "TestPassword123!"

        encrypted_password = utils.encrypt_password_with_rsa(
            original_password, public_key
        )
        assert isinstance(encrypted_password, bytes)
        assert len(encrypted_password) > 0

        decrypted_password = utils.decrypt_password_with_rsa(
            encrypted_password, private_key
        )
        assert decrypted_password == original_password

    def test_is_private_key_encrypted_unencrypted(self, temp_dir):
        """Test detection of unencrypted private key."""
        private_key, _ = utils.generate_rsa_keypair()
        key_path = os.path.join(temp_dir, "unencrypted_key.pem")

        utils.save_private_key(private_key, key_path, password=None)
        assert os.path.exists(key_path)

        is_encrypted = utils.is_private_key_encrypted(key_path)
        assert not is_encrypted

    def test_is_private_key_encrypted_encrypted(self, temp_dir):
        """Test detection of encrypted private key."""
        private_key, _ = utils.generate_rsa_keypair()
        key_path = os.path.join(temp_dir, "encrypted_key.pem")
        password = "SecureKeyPassword123!"

        utils.save_private_key(private_key, key_path, password=password)
        assert os.path.exists(key_path)

        is_encrypted = utils.is_private_key_encrypted(key_path)
        assert is_encrypted

    def test_load_encrypted_key_without_password(self, temp_dir):
        """Test that loading encrypted key without password raises clear error."""
        private_key, _ = utils.generate_rsa_keypair()
        key_path = os.path.join(temp_dir, "encrypted_key.pem")
        password = "SecureKeyPassword123!"

        utils.save_private_key(private_key, key_path, password=password)

        with pytest.raises(ValueError) as exc_info:
            utils.load_private_key(key_path, password=None)

        assert "encrypted but no password was provided" in str(exc_info.value)

    def test_load_encrypted_key_with_wrong_password(self, temp_dir):
        """Test that loading encrypted key with wrong password raises clear error."""
        private_key, _ = utils.generate_rsa_keypair()
        key_path = os.path.join(temp_dir, "encrypted_key.pem")
        password = "SecureKeyPassword123!"

        utils.save_private_key(private_key, key_path, password=password)

        with pytest.raises(ValueError) as exc_info:
            utils.load_private_key(key_path, password="WrongPassword")

        assert "Incorrect password" in str(exc_info.value)


class TestCryptographicFunctions:
    """Test encryption and key derivation functions."""

    def test_derive_key(self):
        """Test key derivation with Argon2id."""
        password = "TestPassword123"
        salt = os.urandom(utils.SALT_SIZE)

        key = utils.derive_key(password, salt)

        assert isinstance(key, bytes)
        assert len(key) == utils.KEY_SIZE

        key2 = utils.derive_key(password, salt)
        assert key == key2

        salt2 = os.urandom(utils.SALT_SIZE)
        key3 = utils.derive_key(password, salt2)
        assert key != key3

    def test_encrypt_decrypt_file_rsa_mode(self, test_text_file, temp_dir):
        """Test file encryption and decryption with RSA mode."""
        private_key, public_key = utils.generate_rsa_keypair()
        password = "SecurePassword123!"
        encrypted_password = utils.encrypt_password_with_rsa(password, public_key)

        encrypted_path = os.path.join(temp_dir, "encrypted.bin")
        decrypted_path = os.path.join(temp_dir, "decrypted.txt")

        utils.encrypt_file(test_text_file, encrypted_path, password, encrypted_password)
        assert os.path.exists(encrypted_path)

        original_size = os.path.getsize(test_text_file)
        encrypted_size = os.path.getsize(encrypted_path)
        assert encrypted_size > original_size

        utils.decrypt_file(encrypted_path, decrypted_path, private_key=private_key)
        assert os.path.exists(decrypted_path)

        with (
            open(test_text_file, "rb") as original,
            open(decrypted_path, "rb") as decrypted,
        ):
            assert original.read() == decrypted.read()

    def test_encrypt_decrypt_file_password_mode(self, test_text_file, temp_dir):
        """Test file encryption and decryption with password mode."""
        password = "SecurePassword123!"

        encrypted_path = os.path.join(temp_dir, "encrypted_pwd.bin")
        decrypted_path = os.path.join(temp_dir, "decrypted_pwd.txt")

        utils.encrypt_file(
            test_text_file, encrypted_path, password, encrypted_password=None
        )
        assert os.path.exists(encrypted_path)

        original_size = os.path.getsize(test_text_file)
        encrypted_size = os.path.getsize(encrypted_path)
        assert encrypted_size > original_size

        utils.decrypt_file(encrypted_path, decrypted_path, password=password)
        assert os.path.exists(decrypted_path)

        with (
            open(test_text_file, "rb") as original,
            open(decrypted_path, "rb") as decrypted,
        ):
            assert original.read() == decrypted.read()

    def test_decrypt_with_wrong_password(self, test_text_file, temp_dir):
        """Test that decryption fails with wrong password."""
        password = "CorrectPassword123!"
        wrong_password = "WrongPassword456!"

        encrypted_path = os.path.join(temp_dir, "encrypted.bin")
        decrypted_path = os.path.join(temp_dir, "decrypted.txt")

        utils.encrypt_file(
            test_text_file, encrypted_path, password, encrypted_password=None
        )

        with pytest.raises(ValueError, match="Wrong password or key"):
            utils.decrypt_file(encrypted_path, decrypted_path, password=wrong_password)

    def test_decrypt_with_wrong_key(self, test_text_file, temp_dir):
        """Test that decryption fails with wrong RSA key."""
        _private_key1, public_key1 = utils.generate_rsa_keypair()
        private_key2, _ = utils.generate_rsa_keypair()

        password = "CorrectPassword123!"
        encrypted_password = utils.encrypt_password_with_rsa(password, public_key1)

        encrypted_path = os.path.join(temp_dir, "encrypted.bin")
        decrypted_path = os.path.join(temp_dir, "decrypted.txt")

        utils.encrypt_file(test_text_file, encrypted_path, password, encrypted_password)

        with pytest.raises(ValueError, match="Wrong password or key"):
            utils.decrypt_file(encrypted_path, decrypted_path, private_key=private_key2)


class TestConstants:
    """Test that constants are properly defined."""

    def test_constants_defined(self):
        """Test that all required constants are defined."""
        assert hasattr(utils, "CHUNK_SIZE")
        assert hasattr(utils, "LENGTH_HEADER_BITS")
        assert hasattr(utils, "SALT_SIZE")
        assert hasattr(utils, "NONCE_SIZE")
        assert hasattr(utils, "TAG_SIZE")
        assert hasattr(utils, "KEY_SIZE")
        assert hasattr(utils, "ARGON2_TIME_COST")
        assert hasattr(utils, "ARGON2_MEMORY_COST")
        assert hasattr(utils, "ARGON2_PARALLELISM")

    def test_constants_values(self):
        """Test that constants have sensible values."""
        assert utils.CHUNK_SIZE > 0
        assert utils.LENGTH_HEADER_BITS == 32
        assert utils.SALT_SIZE == 32
        assert utils.NONCE_SIZE == 12
        assert utils.TAG_SIZE == 16
        assert utils.KEY_SIZE == 32
        assert utils.ARGON2_TIME_COST > 0
        assert utils.ARGON2_MEMORY_COST > 0
        assert utils.ARGON2_PARALLELISM > 0


class TestImageEncryptionDecryption:
    """Test end-to-end image encryption and decryption."""

    def test_encrypt_decrypt_image_password_mode(
        self, test_image, test_text_file, temp_dir
    ):
        """Test encrypting and decrypting with password mode."""
        password = "StrongPassword123!"
        output_image = os.path.join(temp_dir, "encrypted_image.png")

        utils.encrypt_image(
            test_image, [test_text_file], output_image, password=password
        )
        assert os.path.exists(output_image)

        output_dir = os.path.join(temp_dir, "extracted")
        os.makedirs(output_dir, exist_ok=True)

        extracted_files = utils.decrypt_image(
            output_image, output_dir=output_dir, password=password
        )
        assert len(extracted_files) > 0
        assert os.path.basename(test_text_file) in extracted_files

        extracted_file_path = os.path.join(output_dir, os.path.basename(test_text_file))
        assert os.path.exists(extracted_file_path)

        with (
            open(test_text_file, "r") as original,
            open(extracted_file_path, "r") as extracted,
        ):
            assert original.read() == extracted.read()

    def test_encrypt_decrypt_image_rsa_mode(self, test_image, test_text_file, temp_dir):
        """Test encrypting and decrypting with RSA mode."""
        private_key, public_key = utils.generate_rsa_keypair()
        private_key_path = os.path.join(temp_dir, "private.pem")
        public_key_path = os.path.join(temp_dir, "public.pem")

        utils.save_private_key(private_key, private_key_path)
        utils.save_public_key(public_key, public_key_path)

        output_image = os.path.join(temp_dir, "encrypted_image_rsa.png")

        utils.encrypt_image(
            test_image,
            [test_text_file],
            output_image,
            rsa_public_key_path=public_key_path,
        )
        assert os.path.exists(output_image)

        output_dir = os.path.join(temp_dir, "extracted_rsa")
        os.makedirs(output_dir, exist_ok=True)

        extracted_files = utils.decrypt_image(
            output_image, output_dir=output_dir, rsa_private_key_path=private_key_path
        )
        assert len(extracted_files) > 0
        assert os.path.basename(test_text_file) in extracted_files

        extracted_file_path = os.path.join(output_dir, os.path.basename(test_text_file))
        assert os.path.exists(extracted_file_path)

        with (
            open(test_text_file, "r") as original,
            open(extracted_file_path, "r") as extracted,
        ):
            assert original.read() == extracted.read()

    def test_encrypt_decrypt_multiple_files_password_mode(
        self, test_image, test_text_file, test_binary_file, temp_dir
    ):
        """Test encrypting and decrypting multiple files with password mode."""
        password = "MultiFilePassword123!"
        output_image = os.path.join(temp_dir, "multi_encrypted.png")

        utils.encrypt_image(
            test_image,
            [test_text_file, test_binary_file],
            output_image,
            password=password,
        )
        assert os.path.exists(output_image)

        output_dir = os.path.join(temp_dir, "multi_extracted")
        os.makedirs(output_dir, exist_ok=True)

        extracted_files = utils.decrypt_image(
            output_image, output_dir=output_dir, password=password
        )
        assert len(extracted_files) == 2
        assert os.path.basename(test_text_file) in extracted_files
        assert os.path.basename(test_binary_file) in extracted_files

    def test_encrypt_decrypt_multiple_files_rsa_mode(
        self, test_image, test_text_file, test_binary_file, temp_dir
    ):
        """Test encrypting and decrypting multiple files with RSA mode."""
        private_key, public_key = utils.generate_rsa_keypair()
        private_key_path = os.path.join(temp_dir, "private_multi.pem")
        public_key_path = os.path.join(temp_dir, "public_multi.pem")

        utils.save_private_key(private_key, private_key_path)
        utils.save_public_key(public_key, public_key_path)

        output_image = os.path.join(temp_dir, "multi_encrypted_rsa.png")

        utils.encrypt_image(
            test_image,
            [test_text_file, test_binary_file],
            output_image,
            rsa_public_key_path=public_key_path,
        )
        assert os.path.exists(output_image)

        output_dir = os.path.join(temp_dir, "multi_extracted_rsa")
        os.makedirs(output_dir, exist_ok=True)

        extracted_files = utils.decrypt_image(
            output_image, output_dir=output_dir, rsa_private_key_path=private_key_path
        )
        assert len(extracted_files) == 2
        assert os.path.basename(test_text_file) in extracted_files
        assert os.path.basename(test_binary_file) in extracted_files

    def test_encrypt_image_requires_auth(self, test_image, test_text_file, temp_dir):
        """Test that encrypt_image requires either password or RSA key."""
        output_image = os.path.join(temp_dir, "output.png")

        with pytest.raises(ValueError):
            utils.encrypt_image(test_image, [test_text_file], output_image)

    def test_decrypt_image_requires_auth(self, test_image, temp_dir):
        """Test that decrypt_image requires either password or RSA key."""
        output_dir = os.path.join(temp_dir, "output")
        os.makedirs(output_dir, exist_ok=True)

        with pytest.raises(ValueError):
            utils.decrypt_image(test_image, output_dir=output_dir)

    def test_decrypt_image_without_hidden_data(self, test_image, temp_dir):
        """A plain image gives a clear error, not a misleading one about modes."""
        with pytest.raises(ValueError, match="holds no pyRanoid data"):
            utils.decrypt_image(test_image, output_dir=temp_dir, password="any")

    def test_decrypt_black_image_reads_as_no_data(self, temp_dir):
        """An all-black image reads as length 0, too short to be a payload."""
        image_path = os.path.join(temp_dir, "black.png")
        Image.new("RGB", (100, 100)).save(image_path)

        with pytest.raises(ValueError, match="holds no pyRanoid data"):
            utils.decrypt_image(image_path, output_dir=temp_dir, password="any")


class TestNoLeftoverFiles:
    """Intermediate files must never land in, or stay in, the working directory."""

    @pytest.fixture
    def empty_cwd(self, temp_dir, monkeypatch):
        """Run the test from an empty working directory."""
        work_dir = os.path.join(temp_dir, "cwd")
        os.makedirs(work_dir)
        monkeypatch.chdir(work_dir)
        return work_dir

    def test_successful_roundtrip(
        self, empty_cwd, test_image, test_text_file, temp_dir
    ):
        """Hiding and extracting leave nothing in the working directory."""
        output_image = os.path.join(temp_dir, "stego.png")
        output_dir = os.path.join(temp_dir, "extracted")
        os.makedirs(output_dir)

        utils.encrypt_image(test_image, test_text_file, output_image, password="pw")
        utils.decrypt_image(output_image, output_dir=output_dir, password="pw")

        assert os.listdir(empty_cwd) == []

    def test_wrong_password(self, empty_cwd, test_image, test_text_file, temp_dir):
        """A failed extraction leaves nothing behind."""
        output_image = os.path.join(temp_dir, "stego.png")
        output_dir = os.path.join(temp_dir, "extracted")
        os.makedirs(output_dir)
        utils.encrypt_image(test_image, test_text_file, output_image, password="right")

        with pytest.raises(ValueError, match="Wrong password or key"):
            utils.decrypt_image(output_image, output_dir=output_dir, password="wrong")

        assert os.listdir(empty_cwd) == []
        assert os.listdir(output_dir) == []

    def test_image_too_small(
        self, empty_cwd, small_test_image, large_test_file, temp_dir
    ):
        """A failed hide leaves nothing behind."""
        with pytest.raises(ValueError, match="Image too small for data"):
            utils.encrypt_image(
                small_test_image,
                large_test_file,
                os.path.join(temp_dir, "x.png"),
                password="pw",
            )

        assert os.listdir(empty_cwd) == []


class TestCompression:
    """Payloads are gzip-compressed, and older uncompressed images still decrypt."""

    def test_archive_is_gzip(self, test_text_file, temp_dir):
        archive_path = os.path.join(temp_dir, "payload.tar")
        utils.create_tar_archive(test_text_file, archive_path)

        with open(archive_path, "rb") as f:
            assert f.read(2) == b"\x1f\x8b"

    def test_compressible_file_bigger_than_capacity_fits(
        self, small_test_image, temp_dir
    ):
        big_text = os.path.join(temp_dir, "big.txt")
        with open(big_text, "w") as f:
            f.write(
                "a"
                * (utils.file_capacity(utils.carrier_lsb_bytes(small_test_image)) * 10)
            )

        utils.encrypt_image(
            small_test_image, big_text, os.path.join(temp_dir, "o.png"), password="pw"
        )

    def test_decrypts_images_made_before_compression(
        self, test_image, test_text_file, temp_dir, monkeypatch
    ):
        def create_uncompressed_tar(source_file, tar_path):
            with tarfile.open(tar_path, "w") as tar:
                tar.add(source_file, arcname=os.path.basename(source_file))

        stego_image = os.path.join(temp_dir, "old.png")
        with monkeypatch.context() as patched:
            patched.setattr(utils, "create_tar_archive", create_uncompressed_tar)
            utils.encrypt_image(test_image, test_text_file, stego_image, password="pw")

        output_dir = os.path.join(temp_dir, "out")
        os.makedirs(output_dir)
        files = utils.decrypt_image(stego_image, output_dir=output_dir, password="pw")

        assert files == [os.path.basename(test_text_file)]


class TestCapacity:
    """The capacity estimate is safe for files that do not compress, and not far off."""

    @pytest.mark.parametrize(
        ("width", "height", "file_count"),
        [(1000, 1000, 1), (4000, 3000, 1), (4000, 3000, 5)],
    )
    def test_incompressible_files_of_capacity_size_fit_in_rsa_mode(
        self, temp_dir, rsa_keypair, width, height, file_count
    ):
        image_path = os.path.join(temp_dir, "carrier.png")
        Image.new("RGB", (width, height)).save(image_path)
        lsb_bytes = utils.carrier_lsb_bytes(image_path)
        file_size = utils.file_capacity(lsb_bytes, file_count=file_count) // file_count
        file_paths = []
        for index in range(file_count):
            file_path = os.path.join(temp_dir, f"random{index}.bin")
            with open(file_path, "wb") as f:
                f.write(os.urandom(file_size))
            file_paths.append(file_path)

        utils.encrypt_image(
            image_path,
            file_paths,
            os.path.join(temp_dir, "o.png"),
            rsa_public_key_path=rsa_keypair["public_key_path"],
        )

    def test_estimate_is_close_to_the_raw_lsb_space(self, test_image):
        lsb_bytes = 1000 * 1000 * 3 // 8
        assert utils.carrier_lsb_bytes(test_image) == lsb_bytes
        assert 0.99 * lsb_bytes < utils.file_capacity(lsb_bytes) < lsb_bytes

    def test_format_size(self):
        assert utils.format_size(512) == "512 bytes"
        assert utils.format_size(1536) == "1.5 KB"
        assert utils.format_size(5 * 1024**2) == "5.0 MB"


def test_encrypt_image_refuses_non_png_output(test_image, test_text_file, temp_dir):
    """A .jpg name invites lossy re-saving, which destroys the hidden data."""
    output_path = os.path.join(temp_dir, "hidden.jpg")

    with pytest.raises(ValueError, match=r"must be a \.png file"):
        utils.encrypt_image(test_image, test_text_file, output_path, password="pw")

    assert not os.path.exists(output_path)
