"""
Integration tests for hiding files in videos. They need FFmpeg on the PATH.
"""

import filecmp
import glob
import json
import os
import shutil
import subprocess
import tempfile
import time

import pytest

from pyRanoid import utils

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="needs FFmpeg"),
]

WIDTH, HEIGHT, FRAME_COUNT = 64, 48, 10


def make_video(path, rotation=0, seconds=1):
    """Write a 64x48 video at 10 frames a second with sound, optionally marked as rotated."""
    plain_path = path + ".plain.mp4"
    subprocess.run(
        [
            "ffmpeg", "-v", "error",
            "-f", "lavfi", "-i", f"testsrc2=s={WIDTH}x{HEIGHT}:r={FRAME_COUNT}:d={seconds}",
            "-f", "lavfi", "-i", f"sine=d={seconds}",
            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", plain_path,
        ],
        check=True,
    )  # fmt: skip
    subprocess.run(
        [
            "ffmpeg", "-v", "error", "-display_rotation", str(rotation),
            "-i", plain_path, "-c", "copy", path,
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


def stream_codecs(video_path):
    """Return the codec name of every stream in a video."""
    result = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "stream=codec_name", "-of", "json", video_path],
        check=True,
        capture_output=True,
    )  # fmt: skip
    return [stream["codec_name"] for stream in json.loads(result.stdout)["streams"]]


@pytest.fixture
def test_video(temp_dir):
    """A short video with sound."""
    return make_video(os.path.join(temp_dir, "clip.mp4"))


class TestVideoRoundTrip:
    """Hide files in a video and get them back."""

    def test_files_spanning_several_frames_come_back(
        self, test_video, test_text_file, temp_dir, test_password
    ):
        """Files bigger than one frame's 1152 bytes come back intact, with the sound kept."""
        binary_file = random_file(temp_dir, "noise.bin", 3000)
        hidden_video = os.path.join(temp_dir, "hidden.mkv")
        output_dir = os.path.join(temp_dir, "out")
        hide_progress, extract_progress = [], []

        utils.encrypt_video(
            test_video,
            [binary_file, test_text_file],
            hidden_video,
            password=test_password,
            on_progress=hide_progress.append,
        )
        names = utils.decrypt_video(
            hidden_video,
            output_dir,
            password=test_password,
            on_progress=extract_progress.append,
        )

        assert names == ["noise.bin", "test_file.txt"]
        assert len(hide_progress) == FRAME_COUNT
        for progress in (hide_progress, extract_progress):
            assert progress == sorted(progress)
            assert progress[-1] == 1
        for original in (binary_file, test_text_file):
            extracted = os.path.join(output_dir, os.path.basename(original))
            assert filecmp.cmp(original, extracted, shallow=False)
        assert stream_codecs(hidden_video) == ["ffv1", "aac"]

    def test_rsa_mode(self, test_video, test_text_file, temp_dir, rsa_keypair):
        """A video hidden with a public key opens with the private key."""
        hidden_video = os.path.join(temp_dir, "hidden.mkv")
        output_dir = os.path.join(temp_dir, "out")

        utils.encrypt_video(
            test_video,
            [test_text_file],
            hidden_video,
            rsa_public_key_path=rsa_keypair["public_key_path"],
        )
        names = utils.decrypt_video(
            hidden_video,
            output_dir,
            rsa_private_key_path=rsa_keypair["private_key_path"],
        )

        assert names == ["test_file.txt"]

    def test_sideways_video_comes_out_upright(
        self, temp_dir, test_text_file, test_password
    ):
        """A video marked as rotated, as phones record, decodes upright and keeps the files."""
        sideways_video = make_video(os.path.join(temp_dir, "phone.mp4"), rotation=90)
        hidden_video = os.path.join(temp_dir, "hidden.mkv")

        assert utils.video_info(sideways_video)[:2] == (HEIGHT, WIDTH)
        utils.encrypt_video(
            sideways_video, [test_text_file], hidden_video, password=test_password
        )

        assert utils.video_info(hidden_video)[:2] == (HEIGHT, WIDTH)
        names = utils.decrypt_video(
            hidden_video, os.path.join(temp_dir, "out"), password=test_password
        )
        assert names == ["test_file.txt"]


class TestVideoCapacity:
    """The capacity estimate and the size checks."""

    def test_capacity_is_never_over_promised(self, test_video, temp_dir, test_password):
        """A file of exactly the reported capacity fits, though it spans every frame."""
        capacity = utils.file_capacity(utils.carrier_lsb_bytes(test_video))
        fitting_file = random_file(temp_dir, "fits.bin", capacity)

        utils.encrypt_video(
            test_video,
            [fitting_file],
            os.path.join(temp_dir, "hidden.mkv"),
            password=test_password,
        )

    def test_too_much_data_is_refused(self, test_video, temp_dir, test_password):
        """Files bigger than the video can hold are refused before encoding."""
        too_big_file = random_file(temp_dir, "big.bin", WIDTH * HEIGHT * FRAME_COUNT)

        with pytest.raises(ValueError, match="Video too small for data"):
            utils.encrypt_video(
                test_video,
                [too_big_file],
                os.path.join(temp_dir, "hidden.mkv"),
                password=test_password,
            )


class TestVideoErrors:
    """Clear errors for videos pyRanoid cannot use."""

    def test_video_without_hidden_data(self, test_video, temp_dir, test_password):
        """A plain video says it holds nothing."""
        with pytest.raises(ValueError, match="This video holds no pyRanoid data"):
            utils.decrypt_video(test_video, temp_dir, password=test_password)

    def test_lossy_output_is_refused(
        self, test_video, test_text_file, temp_dir, test_password
    ):
        """An .mp4 output would be re-encoded lossily, so it is refused."""
        with pytest.raises(ValueError, match=r"must be a \.mkv file"):
            utils.encrypt_video(
                test_video,
                [test_text_file],
                os.path.join(temp_dir, "hidden.mp4"),
                password=test_password,
            )

    def test_missing_ffmpeg(self, test_video, monkeypatch):
        """Without FFmpeg the error says to install it."""
        monkeypatch.setenv("PATH", "")

        with pytest.raises(ValueError, match="Videos need FFmpeg"):
            utils.carrier_lsb_bytes(test_video)

    def test_ffmpeg_dying_midway_leaves_nothing_behind(
        self, test_text_file, temp_dir, test_password, monkeypatch
    ):
        """
        If FFmpeg dies while writing the video, neither the partial video nor temporary files stay.

        FFmpeg reads 5 seconds of tiny frames before it writes anything, so the video is 6 long.
        """
        temp_root = os.path.join(temp_dir, "tmp")
        os.mkdir(temp_root)
        monkeypatch.setattr(tempfile, "tempdir", temp_root)
        long_video = make_video(os.path.join(temp_dir, "long.mp4"), seconds=6)
        hidden_video = os.path.join(temp_dir, "hidden.mkv")

        processes = []
        real_popen = subprocess.Popen

        def recording_popen(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            processes.append(process)
            return process

        def partial_videos():
            temp_videos = glob.glob(
                os.path.join(temp_root, "**", "*.mkv"), recursive=True
            )
            return temp_videos + glob.glob(hidden_video)

        def kill_encoder_once_it_writes(fraction):
            if fraction < 1:
                return
            deadline = time.monotonic() + 5
            while not partial_videos() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert partial_videos(), "FFmpeg never started writing the video"
            encoder = next(process for process in processes if process.stdin)
            encoder.kill()

        monkeypatch.setattr(subprocess, "Popen", recording_popen)
        with pytest.raises(ValueError, match="FFmpeg failed"):
            utils.encrypt_video(
                long_video,
                [test_text_file],
                hidden_video,
                password=test_password,
                on_progress=kill_encoder_once_it_writes,
            )

        assert partial_videos() == []
        assert os.listdir(temp_root) == []
