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

"""
PyRanoid GUI module.

This module provides the graphical user interface for the PyRanoid steganography
application. It lets users hide files in images, videos and audio and extract them again,
using a GTK4 and libadwaita interface.
"""

import io
import logging
import os
import sys
import threading

import gi
from PIL import Image

from . import APP_ID
from .utils import (
    AUDIO_EXTENSIONS,
    VIDEO_EXTENSIONS,
    carrier_kind,
    carrier_lsb_bytes,
    decrypt_audio,
    decrypt_image,
    decrypt_video,
    encrypt_audio,
    encrypt_image,
    encrypt_video,
    file_capacity,
    format_size,
    is_private_key_encrypted,
)

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk

PACKAGE_DIR = os.path.dirname(__file__)
PREVIEW_MAX_SIZE = 440
RSA_KEY_PROTECTION_INDEX = 1
WEAK_PASSWORD_MAX_SCORE = 3
MEDIUM_PASSWORD_MAX_SCORE = 4
SAVE_DIALOGS = {
    "image": ("Save Image As", ".png"),
    "video": ("Save Video As", ".mkv"),
    "audio": ("Save Audio As", ".flac"),
}

logger = logging.getLogger(__name__)


class pyRanoid:
    """
    Main window of the PyRanoid application.

    Builds the window from pyRanoid.ui and wires its widgets. Hiding and extracting
    run on a worker thread, so the window stays responsive.

    :ivar carrier_path: Path to the chosen carrier image, video or audio file.
    :type carrier_path: str or None
    :ivar carrier_lsb_bytes: Bytes the carrier can hold, kept so adding files does not
        read a video again.
    :type carrier_lsb_bytes: int or None
    :ivar target_rows: Files to hide, mapped to their rows in the list.
    :type target_rows: dict[str, Adw.ActionRow]
    :ivar key_path: Path to the chosen RSA key.
    :type key_path: str or None
    :ivar is_busy: True while a worker reads a carrier, hides or extracts.
    :type is_busy: bool
    :ivar carrier_row_hint: The carrier row's subtitle when no carrier is chosen.
    :type carrier_row_hint: str
    """

    def __init__(self, app):
        builder = Gtk.Builder()
        try:
            builder.add_from_file(os.path.join(PACKAGE_DIR, "pyRanoid.ui"))
        except GLib.Error:
            logger.exception("Failed to load UI file")
            sys.exit(1)

        self.window = builder.get_object("window")
        self.toast_overlay = builder.get_object("toast_overlay")
        self.clear_btn = builder.get_object("clear_btn")
        self.hide_mode_btn = builder.get_object("hide_mode_btn")
        self.carrier_group = builder.get_object("carrier_group")
        self.carrier_row = builder.get_object("carrier_row")
        self.carrier_btn = builder.get_object("carrier_btn")
        self.image_preview = builder.get_object("image_preview")
        self.files_group = builder.get_object("files_group")
        self.add_files_btn = builder.get_object("add_files_btn")
        self.fit_label = builder.get_object("fit_label")
        self.protection_row = builder.get_object("protection_row")
        self.password_row = builder.get_object("password_row")
        self.password_strength_label = builder.get_object("password_strength_label")
        self.key_row = builder.get_object("key_row")
        self.key_btn = builder.get_object("key_btn")
        self.key_password_row = builder.get_object("key_password_row")
        self.run_btn = builder.get_object("run_btn")
        self.spinner = builder.get_object("spinner")
        self.progress_bar = builder.get_object("progress_bar")

        self.carrier_path = None
        self.carrier_lsb_bytes = None
        self.target_rows = {}
        self.key_path = None
        self.is_busy = False
        self.carrier_row_hint = self.carrier_row.get_subtitle()

        self.window.set_application(app)
        Gtk.IconTheme.get_for_display(self.window.get_display()).add_search_path(
            PACKAGE_DIR
        )
        self.window.set_icon_name(APP_ID)

        self.clear_btn.connect("clicked", lambda _: self.clear_all_fields())
        self.hide_mode_btn.connect("toggled", lambda _: self.update_mode())
        self.carrier_btn.connect("clicked", lambda _: self.select_carrier_file())
        self.add_files_btn.connect("clicked", lambda _: self.select_target_file())
        self.protection_row.connect("notify::selected", lambda *_: self.update_mode())
        self.password_row.connect("changed", lambda _: self.on_password_changed())
        self.password_row.connect(
            "entry-activated", lambda _: self.on_password_activate()
        )
        self.key_btn.connect("clicked", lambda _: self.select_rsa_key())
        self.key_password_row.connect("changed", lambda _: self.update_button_state())
        self.run_btn.connect("clicked", lambda _: self.op_handler())

        self.carrier_group.add_controller(file_drop_target(self.on_carrier_chosen))
        self.files_group.add_controller(file_drop_target(self.on_files_chosen))

    # --------------------------------------------------------------------------------------------

    def is_hiding(self):
        """True when hiding files, False when extracting them."""
        return self.hide_mode_btn.get_active()

    # --------------------------------------------------------------------------------------------

    def uses_rsa(self):
        """True when protecting with an RSA key, False when with a password."""
        return self.protection_row.get_selected() == RSA_KEY_PROTECTION_INDEX

    # --------------------------------------------------------------------------------------------

    def update_mode(self):
        """
        Show the fields that the chosen operation and protection need.

        A chosen key is cleared: hiding takes a public key and extracting a private one.
        """
        self.files_group.set_visible(self.is_hiding())
        self.run_btn.set_label("Hide Files" if self.is_hiding() else "Extract Files")
        self.password_row.set_visible(not self.uses_rsa())
        self.password_strength_label.set_visible(self.is_hiding())
        self.key_row.set_visible(self.uses_rsa())
        self.key_row.set_title("Public key" if self.is_hiding() else "Private key")
        self.set_key(None)

    # --------------------------------------------------------------------------------------------

    def on_carrier_chosen(self, file_paths):
        """
        Use a dropped or chosen file as the carrier image, video or audio.

        :param file_paths: Local paths of the files; only the first is used.
        :type file_paths: list[str]
        """
        if self.is_busy:
            return
        if not file_paths:
            self.show_error_dialog(
                "Nothing Added",
                "Only images, videos and audio saved on this computer can be used.",
            )
            return

        self.load_carrier(file_paths[0])

    # --------------------------------------------------------------------------------------------

    def on_files_chosen(self, file_paths):
        """
        Add dropped or chosen files to the files to hide. Folders are skipped.

        :param file_paths: Local paths of the files.
        :type file_paths: list[str]
        """
        valid_files = [path for path in file_paths if os.path.isfile(path)]
        if not valid_files:
            self.show_error_dialog(
                "No Files Added",
                "Only files saved on this computer can be hidden, not folders.",
            )
            return

        self.add_target_files(valid_files)

    # --------------------------------------------------------------------------------------------

    def select_carrier_file(self):
        """Open a file dialog to choose the carrier image, video or audio."""
        carrier_filter = Gtk.FileFilter(name="Images, Videos and Audio")
        carrier_filter.add_mime_type("image/*")
        for extension in VIDEO_EXTENSIONS + AUDIO_EXTENSIONS:
            carrier_filter.add_suffix(extension.removeprefix("."))
        filters = Gio.ListStore.new(Gtk.FileFilter)
        filters.append(carrier_filter)

        dialog = Gtk.FileDialog(
            title="Choose an Image, Video or Audio File", filters=filters
        )

        def on_chosen(_dialog, result):
            chosen_file = finish_file_dialog(dialog.open_finish, result)
            if chosen_file:
                self.on_carrier_chosen(local_paths([chosen_file]))

        dialog.open(self.window, None, on_chosen)

    # --------------------------------------------------------------------------------------------

    def load_carrier(self, file_path):
        """
        Use an image, video or audio file as the carrier: show its name, how much it can
        hide and, for an image, a preview.

        The file is read on a worker thread: measuring a long video or recording takes
        seconds.

        :param file_path: Path to the image, video or audio file.
        :type file_path: str
        """

        def read_carrier():
            lsb_bytes = carrier_lsb_bytes(file_path)
            is_image = carrier_kind(file_path) == "image"
            preview = load_preview(file_path) if is_image else None
            return lsb_bytes, preview

        def on_done(result, error):
            if error:
                self.show_error_dialog("Could Not Open the File", str(error))
                return

            lsb_bytes, preview = result
            self.carrier_path = file_path
            self.carrier_lsb_bytes = lsb_bytes
            capacity = file_capacity(lsb_bytes)
            self.carrier_row.set_subtitle(
                f"{os.path.basename(file_path)} · can hide about {format_size(capacity)}"
            )
            self.image_preview.set_paintable(preview)
            self.image_preview.set_visible(preview is not None)
            self.update_fit_label()
            self.update_button_state()

        self.run_in_background(read_carrier, on_done)

    # --------------------------------------------------------------------------------------------

    def select_target_file(self):
        """Open a file dialog to add one or more files to hide."""
        dialog = Gtk.FileDialog(title="Add Files to Hide")

        def on_chosen(_dialog, result):
            chosen_files = finish_file_dialog(dialog.open_multiple_finish, result)
            if chosen_files:
                self.on_files_chosen(local_paths(chosen_files))

        dialog.open_multiple(self.window, None, on_chosen)

    # --------------------------------------------------------------------------------------------

    def add_target_files(self, file_paths):
        """
        Add files to hide, skipping ones already in the list.

        :param file_paths: Paths of the files to add.
        :type file_paths: list[str]
        """
        for file_path in file_paths:
            if file_path in self.target_rows:
                continue
            row = self.make_file_row(file_path)
            self.files_group.add(row)
            self.target_rows[file_path] = row

        self.update_fit_label()
        self.update_button_state()

    # --------------------------------------------------------------------------------------------

    def make_file_row(self, file_path):
        """
        Make the list row of a file to hide, with a button that removes it.

        :param file_path: Path of the file.
        :type file_path: str
        :return: The row.
        :rtype: Adw.ActionRow
        """
        row = Adw.ActionRow(
            title=os.path.basename(file_path),
            subtitle=format_size(os.path.getsize(file_path)),
            use_markup=False,
        )
        remove_btn = Gtk.Button(
            icon_name="user-trash-symbolic",
            tooltip_text="Remove",
            valign=Gtk.Align.CENTER,
        )
        remove_btn.add_css_class("flat")
        remove_btn.connect("clicked", lambda _: self.remove_target_file(file_path))
        row.add_suffix(remove_btn)
        return row

    # --------------------------------------------------------------------------------------------

    def remove_target_file(self, file_path):
        """
        Remove a file from the files to hide.

        :param file_path: Path of the file.
        :type file_path: str
        """
        self.files_group.remove(self.target_rows.pop(file_path))
        self.update_fit_label()
        self.update_button_state()

    # --------------------------------------------------------------------------------------------

    def update_fit_label(self):
        """Tell whether the files to hide fit in the carrier image, video or audio."""
        has_carrier_and_files = bool(self.carrier_path and self.target_rows)
        self.fit_label.set_visible(has_carrier_and_files)
        if not has_carrier_and_files:
            return

        files_size = sum(os.path.getsize(path) for path in self.target_rows)
        capacity = file_capacity(
            self.carrier_lsb_bytes, file_count=len(self.target_rows)
        )
        if files_size <= capacity:
            self.fit_label.set_text(
                f"{format_size(files_size)} of about {format_size(capacity)}: fits"
            )
            self.fit_label.set_css_classes(["success"])
        else:
            self.fit_label.set_text(
                f"{format_size(files_size)}, but the {carrier_kind(self.carrier_path)} holds about "
                f"{format_size(capacity)}. It still fits if the files compress well."
            )
            self.fit_label.set_css_classes(["warning"])

    # --------------------------------------------------------------------------------------------

    def select_rsa_key(self):
        """Open a file dialog to choose the public (hide) or private (extract) RSA key."""
        key_filter = Gtk.FileFilter(name="PEM Keys")
        key_filter.add_pattern("*.pem")
        filters = Gio.ListStore.new(Gtk.FileFilter)
        filters.append(key_filter)

        title = "Choose a Public Key" if self.is_hiding() else "Choose a Private Key"
        dialog = Gtk.FileDialog(title=title, filters=filters)

        def on_chosen(_dialog, result):
            chosen_file = finish_file_dialog(dialog.open_finish, result)
            if chosen_file:
                self.set_key(chosen_file.get_path())

        dialog.open(self.window, None, on_chosen)

    # --------------------------------------------------------------------------------------------

    def set_key(self, key_path):
        """
        Use an RSA key, and ask for its password if it is an encrypted private key.

        :param key_path: Path to the key, or None to clear it.
        :type key_path: str or None
        """
        self.key_path = key_path
        self.key_row.set_subtitle(
            os.path.basename(key_path) if key_path else "No key chosen"
        )
        needs_key_password = bool(
            key_path and not self.is_hiding() and is_private_key_encrypted(key_path)
        )
        self.key_password_row.set_text("")
        self.key_password_row.set_visible(needs_key_password)
        self.update_button_state()

    # --------------------------------------------------------------------------------------------

    def on_password_changed(self):
        """Update the strength indicator and the run button as the password is typed."""
        self.update_password_strength(self.password_row.get_text())
        self.update_button_state()

    # --------------------------------------------------------------------------------------------

    def on_password_activate(self):
        """Run the operation when Enter is pressed in the password field."""
        if self.run_btn.get_sensitive():
            self.op_handler()

    # --------------------------------------------------------------------------------------------

    def update_password_strength(self, password):
        """
        Show the password strength as Weak (red), Medium (orange) or Strong (green).

        :param password: The password to evaluate.
        :type password: str
        """
        if not password:
            self.password_strength_label.set_text("")
            return

        score = self.password_score(password)
        if score <= WEAK_PASSWORD_MAX_SCORE:
            strength, css_class = "Weak", "error"
        elif score <= MEDIUM_PASSWORD_MAX_SCORE:
            strength, css_class = "Medium", "warning"
        else:
            strength, css_class = "Strong", "success"

        self.password_strength_label.set_text(strength)
        self.password_strength_label.set_css_classes([css_class])

    # --------------------------------------------------------------------------------------------

    def update_button_state(self):
        """
        Enable the run button when everything the operation needs is set, and the carrier
        button while nothing runs.
        """
        if self.uses_rsa():
            has_key_password = not self.key_password_row.get_visible() or bool(
                self.key_password_row.get_text()
            )
            has_secret = bool(self.key_path) and has_key_password
        else:
            has_secret = bool(self.password_row.get_text().strip())
        has_files = bool(self.target_rows) or not self.is_hiding()

        self.run_btn.set_sensitive(
            bool(self.carrier_path) and has_files and has_secret and not self.is_busy
        )
        self.carrier_btn.set_sensitive(not self.is_busy)

    # --------------------------------------------------------------------------------------------

    def clear_all_fields(self):
        """Reset the window: no carrier, no files, no password and no key."""
        self.carrier_path = None
        self.carrier_row.set_subtitle(self.carrier_row_hint)
        self.image_preview.set_visible(False)

        for row in self.target_rows.values():
            self.files_group.remove(row)
        self.target_rows = {}

        self.password_row.set_text("")
        self.update_fit_label()
        self.set_key(None)

    # --------------------------------------------------------------------------------------------

    def op_handler(self):
        """Hide the files or extract them, after asking where to save the result."""
        if not self.is_hiding():
            self.choose_output_folder()
            return

        password = self.password_row.get_text()
        is_weak = self.password_score(password) <= WEAK_PASSWORD_MAX_SCORE
        if self.uses_rsa() or not is_weak:
            self.choose_output_file()
            return

        dialog = Adw.AlertDialog(
            heading="Weak Password",
            body="A stronger password protects the hidden files better. "
            "Use this one anyway?",
        )
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("continue", "Use Anyway")
        dialog.set_response_appearance("continue", Adw.ResponseAppearance.DESTRUCTIVE)

        def on_response(_dialog, response):
            if response == "continue":
                self.choose_output_file()

        dialog.connect("response", on_response)
        dialog.present(self.window)

    # --------------------------------------------------------------------------------------------

    def choose_output_file(self):
        """Ask where to save the carrier with the hidden files, then hide them."""
        carrier_name = os.path.splitext(os.path.basename(self.carrier_path))[0]
        title, extension = SAVE_DIALOGS[carrier_kind(self.carrier_path)]
        dialog = Gtk.FileDialog(
            title=title, initial_name=f"{carrier_name}-hidden{extension}"
        )

        def on_chosen(_dialog, result):
            chosen_file = finish_file_dialog(dialog.save_finish, result)
            if not chosen_file:
                return
            self.start_hide(chosen_file.get_path())

        dialog.save(self.window, None, on_chosen)

    # --------------------------------------------------------------------------------------------

    def choose_output_folder(self):
        """Ask which folder to extract into, then extract the hidden files."""
        dialog = Gtk.FileDialog(title="Extract Files To")

        def on_chosen(_dialog, result):
            chosen_folder = finish_file_dialog(dialog.select_folder_finish, result)
            if chosen_folder:
                self.start_extract(chosen_folder.get_path())

        dialog.select_folder(self.window, None, on_chosen)

    # --------------------------------------------------------------------------------------------

    def start_hide(self, output_path):
        """
        Hide the chosen files in the chosen image, video or audio, on a worker thread.

        :param output_path: Path of the image, video or audio file to write.
        :type output_path: str
        """
        carrier_path = self.carrier_path
        hide_files = {
            "image": encrypt_image,
            "video": encrypt_video,
            "audio": encrypt_audio,
        }[carrier_kind(carrier_path)]
        target_paths = list(self.target_rows)
        password = None if self.uses_rsa() else self.password_row.get_text()
        key_path = self.key_path if self.uses_rsa() else None

        def hide():
            hide_files(
                carrier_path,
                target_paths,
                output_path,
                password=password,
                rsa_public_key_path=key_path,
                on_progress=self.report_progress,
            )

        def on_done(_result, error):
            if error:
                self.show_error_dialog("Could Not Hide the Files", str(error))
                return
            self.show_toast(
                f"Files hidden in {os.path.basename(output_path)}",
                "Show in Folder",
                lambda: launcher_for(output_path).open_containing_folder(
                    self.window, None, None
                ),
            )

        self.run_in_background(hide, on_done)

    # --------------------------------------------------------------------------------------------

    def start_extract(self, output_dir):
        """
        Extract the hidden files from the chosen image, video or audio, on a worker thread.

        :param output_dir: Folder to extract the files into.
        :type output_dir: str
        """
        carrier_path = self.carrier_path
        extract_hidden_files = {
            "image": decrypt_image,
            "video": decrypt_video,
            "audio": decrypt_audio,
        }[carrier_kind(carrier_path)]
        password = None if self.uses_rsa() else self.password_row.get_text()
        key_path = self.key_path if self.uses_rsa() else None
        key_password = self.key_password_row.get_text() or None

        def extract():
            return extract_hidden_files(
                carrier_path,
                output_dir,
                password=password,
                rsa_private_key_path=key_path,
                key_password=key_password,
                on_progress=self.report_progress,
            )

        def on_done(extracted_files, error):
            if error:
                self.show_error_dialog("Could Not Extract the Files", str(error))
                return
            self.show_toast(
                f"Extracted {', '.join(extracted_files)}",
                "Open Folder",
                lambda: launcher_for(output_dir).launch(self.window, None, None),
            )

        self.run_in_background(extract, on_done)

    # --------------------------------------------------------------------------------------------

    def run_in_background(self, task, on_done):
        """
        Run task() on a worker thread, then on_done(result, error) on the GTK main loop.

        :param task: The work to do; must not touch any widget.
        :type task: callable
        :param on_done: Called with the task's result and None, or None and the exception.
        :type on_done: callable
        """
        self.set_busy(True)

        def finish(result, error):
            self.set_busy(False)
            on_done(result, error)

        def worker():
            try:
                result = task()
            except Exception as e:
                logger.exception("Background task failed")
                GLib.idle_add(finish, None, e)
            else:
                GLib.idle_add(finish, result, None)

        threading.Thread(target=worker, daemon=True).start()

    # --------------------------------------------------------------------------------------------

    def set_busy(self, is_busy):
        """
        Show a spinner and a progress bar, and block a second run, while the worker runs.

        :param is_busy: True while the worker runs.
        :type is_busy: bool
        """
        self.is_busy = is_busy
        self.spinner.set_visible(is_busy)
        self.spinner.set_spinning(is_busy)
        self.progress_bar.set_fraction(0)
        self.progress_bar.set_visible(is_busy)
        self.update_button_state()

    # --------------------------------------------------------------------------------------------

    def report_progress(self, fraction):
        """
        Move the progress bar; safe to call from the worker thread.

        :param fraction: How much of the work is done, from 0 to 1.
        :type fraction: float
        """
        GLib.idle_add(self.progress_bar.set_fraction, fraction)

    # --------------------------------------------------------------------------------------------

    def show_toast(self, title, button_label, on_button_clicked):
        """
        Show a short message at the bottom of the window, with one action button.

        :param title: The message.
        :type title: str
        :param button_label: Label of the action button.
        :type button_label: str
        :param on_button_clicked: Called when the button is clicked.
        :type on_button_clicked: callable
        """
        toast = Adw.Toast(
            title=title, button_label=button_label, use_markup=False, timeout=10
        )
        toast.connect("button-clicked", lambda _: on_button_clicked())
        self.toast_overlay.add_toast(toast)

    # --------------------------------------------------------------------------------------------

    def show_error_dialog(self, heading, body):
        """
        Show an error to the user.

        :param heading: Short summary of what failed.
        :type heading: str
        :param body: Details, usually the exception message.
        :type body: str
        """
        dialog = Adw.AlertDialog(heading=heading, body=body)
        dialog.add_response("ok", "OK")
        dialog.present(self.window)

    # --------------------------------------------------------------------------------------------

    @staticmethod
    def password_score(password):
        """
        Calculate a password strength score.

        The score is based on multiple criteria:
        - Length >= 8 characters (+1)
        - Contains uppercase letters (+1)
        - Contains lowercase letters (+1)
        - Contains digits (+1)
        - Contains special characters (+1)
        - High character diversity (+1)

        :param password: The password to evaluate.
        :type password: str
        :return: Password strength score (0-6).
        :rtype: int
        """
        score = 0

        if len(password) >= 8:
            score += 1

        if any(char.isupper() for char in password):
            score += 1
        if any(char.islower() for char in password):
            score += 1
        if any(char.isdigit() for char in password):
            score += 1
        if any(not char.isalnum() for char in password):
            score += 1

        unique_chars = set(password)
        if len(unique_chars) >= len(password) / 2:
            score += 1

        return score


# --------------------------------------------------------------------------------------------


def file_drop_target(on_paths_dropped):
    """
    Make a drop target that passes the local paths of dropped files to a callback.

    :param on_paths_dropped: Called with the list of dropped paths.
    :type on_paths_dropped: callable
    :return: The drop target, to add to a widget.
    :rtype: Gtk.DropTarget
    """
    drop_target = Gtk.DropTarget.new(Gdk.FileList, Gdk.DragAction.COPY)

    def on_drop(_drop_target, file_list, _x, _y):
        on_paths_dropped(local_paths(file_list.get_files()))
        return True

    drop_target.connect("drop", on_drop)
    return drop_target


# --------------------------------------------------------------------------------------------


def finish_file_dialog(finish, result):
    """
    Return what a Gtk.FileDialog call chose, or None if the user cancelled it.

    :param finish: The dialog's matching *_finish method.
    :type finish: callable
    :param result: The async result passed to the callback.
    :type result: Gio.AsyncResult
    :return: The chosen file(s), or None.
    :rtype: Gio.File or Gio.ListModel or None
    """
    try:
        return finish(result)
    except GLib.Error as error:
        if error.matches(Gtk.dialog_error_quark(), Gtk.DialogError.DISMISSED):
            return None
        raise


# --------------------------------------------------------------------------------------------


def local_paths(files):
    """
    Return the local paths of files, leaving out ones that have none.

    Files on a phone or network share that is not mounted have no local path.

    :param files: The files.
    :type files: list[Gio.File] or Gio.ListModel
    :return: Their local paths.
    :rtype: list[str]
    """
    paths = [file.get_path() for file in files]
    return [path for path in paths if path is not None]


# --------------------------------------------------------------------------------------------


def launcher_for(path):
    """
    Make a launcher that opens a file or folder in the desktop's default app.

    :param path: Path of the file or folder.
    :type path: str
    :return: The launcher.
    :rtype: Gtk.FileLauncher
    """
    return Gtk.FileLauncher.new(Gio.File.new_for_path(path))


# --------------------------------------------------------------------------------------------


def load_preview(image_path):
    """
    Make a small texture of an image for the preview.

    :param image_path: Path to the image.
    :type image_path: str
    :return: The preview texture.
    :rtype: Gdk.Texture
    """
    with Image.open(image_path) as image:
        image.thumbnail((PREVIEW_MAX_SIZE, PREVIEW_MAX_SIZE))
        png_bytes = io.BytesIO()
        image.convert("RGB").save(png_bytes, format="PNG")
    return Gdk.Texture.new_from_bytes(GLib.Bytes.new(png_bytes.getvalue()))


# --------------------------------------------------------------------------------------------


def main():
    """Main entry point for GUI application."""
    app = Adw.Application(application_id=APP_ID)

    def on_activate(app):
        window = app.get_active_window()
        if window is None:
            window = pyRanoid(app).window
        window.present()

    app.connect("activate", on_activate)
    sys.exit(app.run(None))


if __name__ == "__main__":
    main()
