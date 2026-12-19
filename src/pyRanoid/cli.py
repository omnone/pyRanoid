"""
PyRanoid CLI module.

This module provides a command-line interface for the PyRanoid steganography
application. It allows users to encrypt files into images, videos and audio and decrypt
them again using an interactive terminal interface.
"""

import argparse
import contextlib
import getpass
import importlib.util
import os
import shutil
import sys
import textwrap
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
)
from rich.text import Text

from . import APP_ID
from .utils import (
    carrier_kind,
    carrier_lsb_bytes,
    check_flac_output,
    check_mkv_output,
    check_png_output,
    decrypt_audio,
    decrypt_image,
    decrypt_video,
    encrypt_audio,
    encrypt_image,
    encrypt_video,
    file_capacity,
    format_size,
    generate_rsa_keypair,
    is_private_key_encrypted,
    save_private_key,
    save_public_key,
)

console = Console()

DESKTOP_ENTRY = """[Desktop Entry]
Type=Application
Name=pyRanoid
Comment=Hide encrypted files inside images, videos and audio
Exec="{python}" -m pyRanoid.gui
Icon={app_id}
Terminal=false
Categories=Utility;
"""

# --------------------------------------------------------------------------------------------


def print_banner():
    """Print the application banner."""

    banner = textwrap.dedent(r"""
                     ____                   _     _                                                                                       
         _ __  _   _|  _ \ __ _ _ __   ___ (_) __| |                                                                                      
        | '_ \| | | | |_) / _` | '_ \ / _ \| |/ _` |                                                                                     
        | |_) | |_| |  _ < (_| | | | | (_) | | (_| |                                                                                     
        | .__/ \__, |_| \_\__,_|_| |_|\___/|_|\__,_|                                                                                     
        |_|    |___/    
    """)

    console.print(
        Panel(
            Text(banner + "\n(github.com/omnone/pyRanoid)", style="purple"),
            border_style="purple",
        )
    )


# --------------------------------------------------------------------------------------------


def validate_path(path_str, must_exist=True):
    """Validate that a path exists."""
    path = Path(path_str)
    if must_exist and not path.exists():
        console.print(f"[red]Error: Path '{path_str}' does not exist.[/red]")
        sys.exit(1)
    return path_str


# --------------------------------------------------------------------------------------------


def get_password(verify=False):
    """Get password from user with optional verification."""
    password = getpass.getpass("Enter password: ")
    if verify:
        password_verify = getpass.getpass("Reenter password: ")
        if password != password_verify:
            console.print("[red]Error: Passwords don't match.[/red]")
            sys.exit(1)
    return password


# --------------------------------------------------------------------------------------------


@contextlib.contextmanager
def progress_bar(description):
    """
    Show a progress bar while hiding or extracting.

    :param description: What is being done, shown beside the bar.
    :type description: str
    :return: Context manager giving a callback that takes the fraction done (0 to 1).
    """
    columns = (
        SpinnerColumn(),
        TextColumn("[bold green]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
    )
    with Progress(*columns, console=console, transient=True) as progress:
        task = progress.add_task(description, total=1)
        yield lambda fraction: progress.update(task, completed=fraction)


# --------------------------------------------------------------------------------------------


def get_key_password():
    """Get password for RSA private key (required for encrypted keys)."""
    password = getpass.getpass("Enter RSA private key password: ")
    return password if password else None


# --------------------------------------------------------------------------------------------


def encrypt_command(args):
    """Handle the encrypt command."""
    validate_path(args.image, must_exist=True)
    for file_path in args.files:
        validate_path(file_path, must_exist=True)
    file_names = ", ".join(args.files)
    kind = carrier_kind(args.image)
    if kind == "video":
        check_output, hide_files = check_mkv_output, encrypt_video
        output = args.output or "output.mkv"
    elif kind == "audio":
        check_output, hide_files = check_flac_output, encrypt_audio
        output = args.output or "output.flac"
    else:
        check_output, hide_files = check_png_output, encrypt_image
        output = args.output or "output.png"
    try:
        check_output(output)
    except ValueError as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)

    if args.public_key:
        validate_path(args.public_key, must_exist=True)
    else:
        password = (
            args.password if args.password is not True else get_password(verify=True)
        )

    try:
        with progress_bar(f"Hiding {file_names} in {args.image}...") as on_progress:
            if args.public_key:
                hide_files(
                    args.image,
                    args.files,
                    output_path=output,
                    rsa_public_key_path=args.public_key,
                    on_progress=on_progress,
                )
                absolute_output_path = os.path.abspath(output)
                console.print(
                    f"[green]✓ Successfully hidden {file_names} in {args.image} as {absolute_output_path}[/green]"
                )
                console.print(
                    "[yellow]Note: A random password was generated and encrypted with your RSA public key.[/yellow]"
                )
            else:
                hide_files(
                    args.image,
                    args.files,
                    output_path=output,
                    password=password,
                    on_progress=on_progress,
                )
                absolute_output_path = os.path.abspath(output)
                console.print(
                    f"[green]✓ Successfully hidden {file_names} in {args.image} as {absolute_output_path}[/green]"
                )
    except Exception as e:
        console.print(f"[red]Error during encryption: {e}[/red]")
        sys.exit(1)


# --------------------------------------------------------------------------------------------


def decrypt_command(args):
    """Handle the decrypt command."""
    validate_path(args.image, must_exist=True)
    extract_hidden_files = {
        "image": decrypt_image,
        "video": decrypt_video,
        "audio": decrypt_audio,
    }[carrier_kind(args.image)]

    output_dir = Path(args.output_dir)
    if not output_dir.exists():
        console.print(
            f"[yellow]Warning: Output directory '{args.output_dir}' does not exist. Creating it...[/yellow]"
        )
        output_dir.mkdir(parents=True, exist_ok=True)

    try:
        if args.private_key:
            validate_path(args.private_key, must_exist=True)

            if args.key_password:
                key_password = args.key_password
            elif is_private_key_encrypted(args.private_key):
                key_password = get_key_password()
                if not key_password:
                    console.print(
                        "[red]Error: The private key is encrypted but no password was provided.[/red]"
                    )
                    sys.exit(1)
            else:
                key_password = None

            max_attempts = 3
            for attempt in range(max_attempts):
                try:
                    with progress_bar(f"Decrypting {args.image}...") as on_progress:
                        files = extract_hidden_files(
                            args.image,
                            output_dir=args.output_dir,
                            rsa_private_key_path=args.private_key,
                            key_password=key_password,
                            on_progress=on_progress,
                        )
                    break
                except ValueError as e:
                    error_msg = str(e)
                    if "Incorrect password" in error_msg:
                        if attempt < max_attempts - 1:
                            console.print(
                                f"[red]Incorrect password. Attempt {attempt + 2}/{max_attempts}[/red]"
                            )
                            key_password = get_key_password()
                            if not key_password:
                                console.print(
                                    "[red]Error: Password cannot be empty.[/red]"
                                )
                                sys.exit(1)
                        else:
                            console.print(
                                f"[red]Error: Maximum attempts reached. {e}[/red]"
                            )
                            sys.exit(1)
                    else:
                        raise
        else:
            password = (
                args.password
                if args.password is not True
                else get_password(verify=False)
            )
            with progress_bar(f"Decrypting {args.image}...") as on_progress:
                files = extract_hidden_files(
                    args.image,
                    output_dir=args.output_dir,
                    password=password,
                    on_progress=on_progress,
                )

        absolute_output_dir = os.path.abspath(args.output_dir)
        console.print(
            f"[green]✓ Successfully extracted file(s) {', '.join(files)} to {absolute_output_dir}[/green]"
        )
    except Exception as e:
        console.print(f"[red]Error during decryption: {e}[/red]")
        sys.exit(1)


# --------------------------------------------------------------------------------------------


def capacity_command(args):
    """Handle the capacity command."""
    validate_path(args.image, must_exist=True)

    try:
        capacity = file_capacity(carrier_lsb_bytes(args.image))
    except Exception as e:
        console.print(f"[red]Error reading {args.image}: {e}[/red]")
        sys.exit(1)

    console.print(
        f"[green]{args.image} can hide about {format_size(capacity)} of files "
        "(more if they compress).[/green]"
    )


# --------------------------------------------------------------------------------------------


def install_launcher_command(args):
    """Handle the install-launcher command: add the GUI to the desktop's app menu."""
    if importlib.util.find_spec("gi") is None:
        console.print(
            '[red]Error: the GUI is not installed. Install "pyranoid[gui]" first.[/red]'
        )
        sys.exit(1)

    data_home = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    icon_dir = os.path.join(data_home, "icons", "hicolor", "512x512", "apps")
    applications_dir = os.path.join(data_home, "applications")
    desktop_path = os.path.join(applications_dir, f"{APP_ID}.desktop")
    exec_python = sys.executable.replace("%", "%%")

    try:
        os.makedirs(icon_dir, exist_ok=True)
        os.makedirs(applications_dir, exist_ok=True)
        package_dir = os.path.dirname(__file__)
        icon_path = shutil.copy(os.path.join(package_dir, f"{APP_ID}.png"), icon_dir)
        with open(desktop_path, "w") as f:
            f.write(DESKTOP_ENTRY.format(python=exec_python, app_id=APP_ID))
    except OSError as e:
        console.print(f"[red]Error installing the launcher: {e}[/red]")
        sys.exit(1)

    console.print("[green]✓ pyRanoid is now in your app menu.[/green]")
    console.print(f"[green]  Launcher: {desktop_path}[/green]")
    console.print(f"[green]  Icon: {icon_path}[/green]")
    console.print("[yellow]Delete these two files to remove it.[/yellow]")


# --------------------------------------------------------------------------------------------


def keygen_command(args):
    """Handle the keygen command to generate RSA key pairs."""
    try:
        if Path(args.private_key).exists() or Path(args.public_key).exists():
            console.print("[yellow]Warning: Key files already exist.[/yellow]")
            response = input("Overwrite existing keys? (yes/no): ")
            if response.lower() not in ["yes", "y"]:
                console.print("[yellow]Key generation cancelled.[/yellow]")
                return

        console.print(
            "[cyan]Do you want to encrypt the private key with a password?[/cyan]"
        )
        console.print("[cyan](Highly recommended for security)[/cyan]")
        encrypt_key = input("Encrypt private key? (yes/no): ")

        key_password = None
        if encrypt_key.lower() in ["yes", "y"]:
            key_password = getpass.getpass("Enter password for private key: ")
            key_password_verify = getpass.getpass("Reenter password: ")
            if key_password != key_password_verify:
                console.print("[red]Error: Passwords don't match.[/red]")
                sys.exit(1)

        with console.status(
            "[bold green]Generating RSA key pair (4096-bit)...[/bold green]",
            spinner="dots",
        ):
            private_key, public_key = generate_rsa_keypair()
            save_private_key(private_key, args.private_key, key_password)
            save_public_key(public_key, args.public_key)

        console.print("[green]✓ RSA key pair generated successfully![/green]")
        console.print(
            f"[green]  Private key: {os.path.abspath(args.private_key)}[/green]"
        )
        console.print(
            f"[green]  Public key: {os.path.abspath(args.public_key)}[/green]"
        )
        console.print(
            "[yellow]⚠ Keep your private key secure! Anyone with access to it can decrypt your files.[/yellow]"
        )
    except Exception as e:
        console.print(f"[red]Error during key generation: {e}[/red]")
        sys.exit(1)


# --------------------------------------------------------------------------------------------


def main():
    """Main CLI entry point."""
    print_banner()

    parser = argparse.ArgumentParser(
        description="PyRanoid - Steganography tool for encrypting files into images, videos and audio",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    encrypt_parser = subparsers.add_parser(
        "encrypt", help="Encrypt files into an image, video or audio file"
    )
    encrypt_parser.add_argument(
        "image",
        metavar="CARRIER",
        help="Path to the carrier image, video or audio file",
    )
    encrypt_parser.add_argument(
        "files", nargs="+", metavar="FILE", help="File(s) to hide in the carrier"
    )
    encrypt_parser.add_argument(
        "-o",
        "--output",
        help="Output path: .png for an image, .mkv for a video, .flac for audio "
        "(default: output.png, output.mkv or output.flac)",
    )

    encrypt_mode = encrypt_parser.add_mutually_exclusive_group(required=True)
    encrypt_mode.add_argument(
        "--public-key",
        dest="public_key",
        help="Path to RSA public key file (RSA mode)",
    )
    encrypt_mode.add_argument(
        "-p",
        "--password",
        nargs="?",
        const=True,
        default=None,
        help="Use password mode (will prompt if no password provided)",
    )

    decrypt_parser = subparsers.add_parser(
        "decrypt", help="Decrypt files from an image, video or audio file"
    )
    decrypt_parser.add_argument(
        "image",
        metavar="CARRIER",
        help="Path to the image, video or audio file containing encrypted data",
    )
    decrypt_parser.add_argument(
        "-d",
        "--output-dir",
        default=".",
        help="Output directory for extracted files (default: current directory)",
    )

    decrypt_mode = decrypt_parser.add_mutually_exclusive_group(required=True)
    decrypt_mode.add_argument(
        "--private-key",
        dest="private_key",
        help="Path to RSA private key file (RSA mode)",
    )
    decrypt_mode.add_argument(
        "-p",
        "--password",
        nargs="?",
        const=True,
        default=None,
        help="Use password mode (will prompt if no password provided)",
    )

    decrypt_parser.add_argument(
        "-k",
        "--key-password",
        default=None,
        help="Password for RSA private key (if encrypted)",
    )

    subparsers.add_parser(
        "install-launcher", help="Add the GUI to your desktop's app menu"
    )

    capacity_parser = subparsers.add_parser(
        "capacity", help="Show how much an image, video or audio file can hide"
    )
    capacity_parser.add_argument(
        "image",
        metavar="CARRIER",
        help="Path to the carrier image, video or audio file",
    )

    keygen_parser = subparsers.add_parser(
        "keygen", help="Generate RSA key pair for encryption/decryption"
    )
    keygen_parser.add_argument(
        "-priv",
        "--private-key",
        default="private_key.pem",
        help="Output path for private key (default: private_key.pem)",
    )
    keygen_parser.add_argument(
        "-pub",
        "--public-key",
        default="public_key.pem",
        help="Output path for public key (default: public_key.pem)",
    )

    args = parser.parse_args()

    if args.command == "encrypt":
        encrypt_command(args)
    elif args.command == "decrypt":
        decrypt_command(args)
    elif args.command == "install-launcher":
        install_launcher_command(args)
    elif args.command == "capacity":
        capacity_command(args)
    elif args.command == "keygen":
        keygen_command(args)
    else:
        parser.print_help()
        sys.exit(0)


# --------------------------------------------------------------------------------------------

if __name__ == "__main__":
    main()
