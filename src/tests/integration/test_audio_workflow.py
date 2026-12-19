"""
Integration tests for hiding files in audio. They need FFmpeg on the PATH.
"""

import errno
import filecmp
import json
import os
import shutil
import subprocess

import numpy as np
import pytest

from pyRanoid import utils

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="needs FFmpeg"),
]

SAMPLE_RATE, CHANNELS, SECONDS = 22050, 2, 3


def make_audio(path):
    """Write a 3-second stereo tone; the extension picks the format."""
    subprocess.run(
        [
            "ffmpeg", "-v", "error",
            "-f", "lavfi", "-i", f"sine=f=440:r={SAMPLE_RATE}:d={SECONDS}",
            "-ac", str(CHANNELS), path,
        ],
        check=True,
    )  # fmt: skip
    return path


def random_file(directory, name, size):
    """Write a file of random bytes, which do not compress."""
    path = os.path.join(directory, name)
    with open(path, "wb") as f:
        f.write(os.urandom(size))
    return path


def all_samples(audio_path):
    """Decode a whole audio file into one array of 16-bit samples."""
    return np.concatenate(list(utils.read_samples(audio_path)))


def audio_stream(audio_path):
    """Return the codec, sample rate and channel count of an audio file."""
    result = subprocess.run(
        [
            "ffprobe", "-v", "error", "-show_entries",
            "stream=codec_name,sample_rate,channels", "-of", "json", audio_path,
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    stream = json.loads(result.stdout)["streams"][0]
    return stream["codec_name"], int(stream["sample_rate"]), stream["channels"]


@pytest.fixture
def test_mp3(temp_dir):
    """A short MP3, whose own duration over-counts its samples."""
    return make_audio(os.path.join(temp_dir, "tone.mp3"))


class TestAudioRoundTrip:
    """Hide files in audio and get them back."""

    def test_files_spanning_several_chunks_come_back(
        self, test_mp3, test_text_file, temp_dir, test_password
    ):
        """Files bigger than one chunk's 8 KB come back, and only the lowest bits change."""
        binary_file = random_file(temp_dir, "noise.bin", 12000)
        hidden_audio = os.path.join(temp_dir, "hidden.flac")
        output_dir = os.path.join(temp_dir, "out")
        hide_progress, extract_progress = [], []

        utils.encrypt_audio(
            test_mp3,
            [binary_file, test_text_file],
            hidden_audio,
            password=test_password,
            on_progress=hide_progress.append,
        )
        names = utils.decrypt_audio(
            hidden_audio,
            output_dir,
            password=test_password,
            on_progress=extract_progress.append,
        )

        assert names == ["noise.bin", "test_file.txt"]
        for progress in (hide_progress, extract_progress):
            assert progress == sorted(progress)
            assert progress[-1] == 1
        for original in (binary_file, test_text_file):
            extracted = os.path.join(output_dir, os.path.basename(original))
            assert filecmp.cmp(original, extracted, shallow=False)
        assert audio_stream(hidden_audio) == ("flac", SAMPLE_RATE, CHANNELS)
        original_samples = all_samples(test_mp3).astype(np.int32)
        hidden_samples = all_samples(hidden_audio)
        assert original_samples.size == hidden_samples.size
        assert np.abs(original_samples - hidden_samples).max() == 1

    def test_rsa_mode(self, temp_dir, test_text_file, rsa_keypair):
        """Audio hidden with a public key opens with the private key."""
        wav = make_audio(os.path.join(temp_dir, "tone.wav"))
        hidden_audio = os.path.join(temp_dir, "hidden.flac")

        utils.encrypt_audio(
            wav,
            [test_text_file],
            hidden_audio,
            rsa_public_key_path=rsa_keypair["public_key_path"],
        )
        names = utils.decrypt_audio(
            hidden_audio,
            os.path.join(temp_dir, "out"),
            rsa_private_key_path=rsa_keypair["private_key_path"],
        )

        assert names == ["test_file.txt"]


class TestAudioCapacity:
    """The capacity estimate and the size checks."""

    def test_capacity_counts_decoded_samples(self, test_mp3):
        """The capacity comes from the decoded samples, not the MP3's estimated duration."""
        decoded_sample_count = all_samples(test_mp3).size

        assert utils.carrier_lsb_bytes(test_mp3) == decoded_sample_count // 8

    def test_capacity_is_never_over_promised(self, test_mp3, temp_dir, test_password):
        """A file of exactly the reported capacity fits, though it spans every chunk."""
        capacity = utils.file_capacity(utils.carrier_lsb_bytes(test_mp3))
        fitting_file = random_file(temp_dir, "fits.bin", capacity)

        utils.encrypt_audio(
            test_mp3,
            [fitting_file],
            os.path.join(temp_dir, "hidden.flac"),
            password=test_password,
        )

    def test_too_much_data_is_refused(self, test_mp3, temp_dir, test_password):
        """Files bigger than the audio can hold are refused before encoding."""
        too_big_file = random_file(
            temp_dir, "big.bin", SAMPLE_RATE * CHANNELS * SECONDS
        )

        with pytest.raises(ValueError, match="Audio too small for data"):
            utils.encrypt_audio(
                test_mp3,
                [too_big_file],
                os.path.join(temp_dir, "hidden.flac"),
                password=test_password,
            )


class TestAudioErrors:
    """Clear errors for audio pyRanoid cannot use."""

    def test_audio_without_hidden_data(self, test_mp3, temp_dir, test_password):
        """Plain audio says it holds nothing."""
        with pytest.raises(ValueError, match="This audio holds no pyRanoid data"):
            utils.decrypt_audio(test_mp3, temp_dir, password=test_password)

    def test_lossy_output_is_refused(
        self, test_mp3, test_text_file, temp_dir, test_password
    ):
        """An .mp3 output would be re-encoded lossily, so it is refused."""
        with pytest.raises(ValueError, match=r"must be a \.flac file"):
            utils.encrypt_audio(
                test_mp3,
                [test_text_file],
                os.path.join(temp_dir, "hidden.mp3"),
                password=test_password,
            )

    def test_missing_ffmpeg(self, test_mp3, monkeypatch):
        """Without FFmpeg the error says to install it."""
        monkeypatch.setenv("PATH", "")

        with pytest.raises(ValueError, match="Audio needs FFmpeg"):
            utils.carrier_lsb_bytes(test_mp3)


class TestEncodeToFile:
    """What a failed move out of the temporary folder leaves at the output path."""

    @staticmethod
    def encode_silence(output_path):
        """Encode a tenth of a second of silence to output_path."""
        utils.encode_to_file(
            ["-f", "s16le", "-ar", str(SAMPLE_RATE), "-ac", "1", "-i", "-", "-c:a", "flac"],
            [np.zeros(SAMPLE_RATE // 10, dtype="<i2")],
            output_path,
        )  # fmt: skip

    def test_partial_new_file_is_removed(self, temp_dir, monkeypatch):
        """A disk that fills up while the file is copied out leaves no partial file."""
        output_path = os.path.join(temp_dir, "hidden.flac")

        def fill_disk_halfway(_source_path, destination_path, copy_function):
            with open(destination_path, "wb") as destination:
                destination.write(b"partial")
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(shutil, "move", fill_disk_halfway)
        with pytest.raises(OSError, match="No space left"):
            self.encode_silence(output_path)

        assert not os.path.exists(output_path)

    def test_existing_file_is_never_removed(self, temp_dir, monkeypatch):
        """A file already at the output path stays when the move cannot even start."""
        output_path = os.path.join(temp_dir, "hidden.flac")
        with open(output_path, "w") as existing:
            existing.write("keep me")

        def refuse(_source_path, _destination_path, copy_function):
            raise PermissionError(errno.EACCES, "Permission denied")

        monkeypatch.setattr(shutil, "move", refuse)
        with pytest.raises(PermissionError):
            self.encode_silence(output_path)

        with open(output_path) as existing:
            assert existing.read() == "keep me"
