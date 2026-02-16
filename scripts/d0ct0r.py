#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.9"
# dependencies = [
#   "typer>=0.15.0",
#   "rich>=13.0.0",
# ]
# ///

from __future__ import annotations

import filecmp
import hashlib
import json
import logging
import os
import platform
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.panel import Panel

CONTEXT_SETTINGS = dict(help_option_names=["-h", "--help"])

APP_NAME = "d0ct0r"
app = typer.Typer(
    name=APP_NAME,
    help=f"{APP_NAME}: patch workflow wrapper with bundle-aware artifact and signing policies",
    no_args_is_help=True,
    context_settings=CONTEXT_SETTINGS,
    pretty_exceptions_short=True,
    pretty_exceptions_show_locals=False,
)

console = Console()


class SignMode(str, Enum):
    AUTO = "auto"
    BINARY = "binary"
    BUNDLE = "bundle"
    SKIP = "skip"


class ArtifactLayout(str, Enum):
    BUNDLE_HIDDEN = "bundle-hidden"
    EXTERNAL = "external"


class ConfigMode(str, Enum):
    ENV = "env"
    FILE = "file"
    NONE = "none"


class MutationScope(str, Enum):
    BINARY_ONLY = "binary-only"
    BUNDLE_GRAPH = "bundle-graph"


@dataclass
class GlobalSettings:
    sudo: bool = False
    verbose: int = 0
    sign_mode: SignMode = SignMode.AUTO
    artifact_layout: ArtifactLayout = ArtifactLayout.BUNDLE_HIDDEN
    artifact_root: Optional[Path] = None


SETTINGS = GlobalSettings()


@dataclass
class TargetContext:
    binary_path: Path
    bundle_root: Optional[Path]

    @property
    def in_app_bundle(self) -> bool:
        return self.bundle_root is not None

    @property
    def executable_dir(self) -> Path:
        return self.binary_path.parent


@dataclass
class ArtifactPaths:
    state_root: Path
    backup_path: Path
    dylib_dir: Path
    config_path: Path
    manifest_path: Path


@dataclass
class MutationTracker:
    binary_mutated: bool = False
    backup_created: bool = False
    dylib_changed: bool = False
    config_changed: bool = False
    output_created: bool = False

    def scope(self, in_app_bundle: bool) -> MutationScope:
        if not in_app_bundle:
            return MutationScope.BINARY_ONLY
        if (
            self.backup_created
            or self.dylib_changed
            or self.config_changed
            or self.output_created
        ):
            return MutationScope.BUNDLE_GRAPH
        return MutationScope.BINARY_ONLY


class BinaryFormat:
    """Binary format detection utilities."""

    MACH_O_MAGIC = {
        0xFEEDFACE: "mach-o 32-bit",
        0xFEEDFACF: "mach-o 64-bit",
        0xCAFEBABE: "mach-o fat binary",
        0xCFFAEDFE: "mach-o 64-bit (reverse)",
        0xCEFAEDFE: "mach-o 32-bit (reverse)",
    }

    ELF_MAGIC = 0x7F454C46  # \x7fELF
    PE_MAGIC = 0x5A4D  # MZ

    @staticmethod
    def detect_format(file_path: Path) -> Tuple[str, bool]:
        try:
            with open(file_path, "rb") as f:
                magic = f.read(4)
                if len(magic) < 4:
                    return "unknown", False

                magic_int_le = int.from_bytes(magic, byteorder="little")
                magic_int_be = int.from_bytes(magic, byteorder="big")

                if magic_int_le in BinaryFormat.MACH_O_MAGIC:
                    return BinaryFormat.MACH_O_MAGIC[magic_int_le], True
                if magic_int_be in BinaryFormat.MACH_O_MAGIC:
                    return BinaryFormat.MACH_O_MAGIC[magic_int_be], True
                if magic_int_le == BinaryFormat.ELF_MAGIC:
                    return "elf", False
                if magic_int_le & 0xFFFF == BinaryFormat.PE_MAGIC:
                    return "pe/coff", False

                return "unknown", False
        except Exception as exc:
            console.print(f"[red]error detecting format for {file_path}: {exc}[/red]")
            return "unknown", False


class TargetInspector:
    """Resolve target shape and app-bundle context."""

    @staticmethod
    def resolve_path(path: Path) -> Path:
        return path.expanduser().resolve(strict=False)

    @staticmethod
    def find_app_bundle_root(binary_path: Path) -> Optional[Path]:
        resolved = TargetInspector.resolve_path(binary_path)
        for parent in [resolved.parent, *resolved.parents]:
            if parent.suffix.lower() == ".app" and parent.is_dir():
                return parent
        return None

    @staticmethod
    def context_for_binary(binary_path: Path) -> TargetContext:
        resolved = TargetInspector.resolve_path(binary_path)
        bundle_root = TargetInspector.find_app_bundle_root(resolved)
        return TargetContext(binary_path=resolved, bundle_root=bundle_root)


class PathUtil:
    @staticmethod
    def short_hash(path: Path) -> str:
        digest = hashlib.sha1(str(path).encode("utf-8")).hexdigest()
        return digest[:10]


class ArtifactPlanner:
    """Compute artifact locations and dylib install names from policy."""

    @staticmethod
    def _external_root_for_target(
        target_ctx: TargetContext, artifact_root: Optional[Path]
    ) -> Path:
        if artifact_root is None:
            raise ValueError("artifact layout 'external' requires --artifact-root")

        if target_ctx.in_app_bundle:
            assert target_ctx.bundle_root is not None
            key = f"{target_ctx.bundle_root.stem}-{PathUtil.short_hash(target_ctx.bundle_root)}"
        else:
            key = f"{target_ctx.binary_path.stem}-{PathUtil.short_hash(target_ctx.binary_path.parent)}"
        return artifact_root / key

    @staticmethod
    def plan(target_ctx: TargetContext, binary_name: str) -> ArtifactPaths:
        if (
            target_ctx.in_app_bundle
            and SETTINGS.artifact_layout == ArtifactLayout.BUNDLE_HIDDEN
        ):
            assert target_ctx.bundle_root is not None
            state_root = target_ctx.bundle_root / "Contents" / "Resources" / ".d0ct0r"
            config_path = target_ctx.bundle_root / "Contents" / "p01s0n.conf"
            dylib_dir = state_root
        elif SETTINGS.artifact_layout == ArtifactLayout.EXTERNAL:
            state_root = ArtifactPlanner._external_root_for_target(
                target_ctx, SETTINGS.artifact_root
            )
            config_path = state_root / "p01s0n.conf"
            dylib_dir = state_root / "dylibs"
        else:
            state_root = target_ctx.executable_dir / ".d0ct0r"
            config_path = state_root / "p01s0n.conf"
            dylib_dir = state_root

        backup_path = state_root / "backups" / f"{binary_name}.d0ct0r.bak"
        manifest_path = state_root / "state" / "manifest.json"

        return ArtifactPaths(
            state_root=state_root,
            backup_path=backup_path,
            dylib_dir=dylib_dir,
            config_path=config_path,
            manifest_path=manifest_path,
        )

    @staticmethod
    def install_name_for_dylib(target_ctx: TargetContext, dylib_path: Path) -> str:
        if SETTINGS.artifact_layout == ArtifactLayout.EXTERNAL:
            return str(dylib_path)

        rel = os.path.relpath(dylib_path, start=target_ctx.executable_dir)
        rel_posix = Path(rel).as_posix()
        return f"@executable_path/{rel_posix}"


class FileOperations:
    """Cross-platform file operations with optional elevation."""

    @staticmethod
    def copy_file(src: Path, dst: Path, use_elevation: bool = False) -> bool:
        console.print(f"[cyan]copying: {src} -> {dst}[/cyan]")

        if not use_elevation:
            try:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                console.print("[green]✓ copied successfully[/green]")
                return True
            except PermissionError:
                if platform.system() == "Windows":
                    console.print("[red]permission denied - run as administrator[/red]")
                    return False
                console.print("[yellow]permission denied - retrying with sudo[/yellow]")
            except Exception as exc:
                console.print(f"[red]copy failed: {exc}[/red]")
                return False

        if platform.system() == "Windows":
            console.print(
                "[red]windows elevation required - run as administrator[/red]"
            )
            return False

        mkdir_cmd = ["sudo", "mkdir", "-p", str(dst.parent)]
        cp_cmd = ["sudo", "cp", "-p", str(src), str(dst)]

        for cmd in (mkdir_cmd, cp_cmd):
            console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                console.print(f"[red]command failed: {result.stderr.strip()}[/red]")
                return False

        console.print("[green]✓ copied with sudo[/green]")
        return True

    @staticmethod
    def files_equal(path_a: Path, path_b: Path) -> bool:
        if not path_a.exists() or not path_b.exists():
            return False
        try:
            return filecmp.cmp(path_a, path_b, shallow=False)
        except Exception:
            return False

    @staticmethod
    def copy_file_if_changed(src: Path, dst: Path, use_elevation: bool = False) -> bool:
        if FileOperations.files_equal(src, dst):
            console.print(f"[dim]unchanged copy target: {dst}[/dim]")
            return False
        if not FileOperations.copy_file(src, dst, use_elevation):
            raise RuntimeError(f"failed to copy {src} -> {dst}")
        return True

    @staticmethod
    def write_text_file(
        file_path: Path, content: str, use_elevation: bool = False
    ) -> bool:
        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                suffix=f".{file_path.name}.tmp",
                delete=False,
            ) as temp_file:
                temp_file.write(content)
                tmp_path = Path(temp_file.name)
            return FileOperations.copy_file(tmp_path, file_path, use_elevation)
        except Exception as exc:
            console.print(f"[red]write failed: {exc}[/red]")
            return False
        finally:
            if tmp_path and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except Exception:
                    pass

    @staticmethod
    def write_text_file_if_changed(
        file_path: Path, content: str, use_elevation: bool = False
    ) -> bool:
        if file_path.exists():
            try:
                existing = file_path.read_text(encoding="utf-8")
                if existing == content:
                    console.print(f"[dim]unchanged file: {file_path}[/dim]")
                    return False
            except Exception:
                pass

        if not FileOperations.write_text_file(file_path, content, use_elevation):
            raise RuntimeError(f"failed to write {file_path}")
        return True

    @staticmethod
    def set_permissions(
        file_path: Path, permissions: int, use_elevation: bool = False
    ) -> bool:
        if not file_path.exists():
            return True

        if not use_elevation:
            try:
                file_path.chmod(permissions)
                console.print(
                    f"[green]✓ restored permissions: {oct(permissions)}[/green]"
                )
                return True
            except PermissionError:
                if platform.system() == "Windows":
                    console.print(
                        "[yellow]windows permission model differs - skipping[/yellow]"
                    )
                    return True
                console.print("[yellow]permission denied - retrying with sudo[/yellow]")
            except Exception as exc:
                console.print(f"[red]permission restore failed: {exc}[/red]")
                return False

        if platform.system() == "Windows":
            console.print(
                "[yellow]windows permission elevation not implemented[/yellow]"
            )
            return True

        cmd = ["sudo", "chmod", oct(permissions)[2:], str(file_path)]
        console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            console.print(f"[red]sudo chmod failed: {result.stderr.strip()}[/red]")
            return False

        console.print(
            f"[green]✓ restored permissions with sudo: {oct(permissions)}[/green]"
        )
        return True


class BackupManager:
    """Backup policy utilities."""

    @staticmethod
    def should_use_backup(input_path: Path, output_path: Optional[Path]) -> bool:
        if output_path is None:
            return True
        return input_path.resolve() == output_path.resolve()

    @staticmethod
    def create_backup(
        source_path: Path,
        backup_path: Path,
        force: bool = False,
        use_elevation: bool = False,
    ) -> Tuple[Path, bool]:
        if backup_path.exists() and not force:
            console.print(f"[yellow]using existing backup: {backup_path}[/yellow]")
            return backup_path, False

        if not source_path.exists():
            raise FileNotFoundError(f"source file not found: {source_path}")

        console.print(
            f"[blue]creating backup: {source_path.name} -> {backup_path.name}[/blue]"
        )
        if not FileOperations.copy_file(source_path, backup_path, use_elevation):
            raise RuntimeError(f"failed to create backup at {backup_path}")
        return backup_path, True


class Signer:
    """Codesigning and verification with bundle-aware auto policy."""

    @staticmethod
    def _run(cmd: List[str]) -> Tuple[bool, str]:
        console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
        result = subprocess.run(cmd, capture_output=True, text=True)
        output = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 0:
            console.print(f"[red]{output.strip()}[/red]")
            return False, output
        return True, output

    @staticmethod
    def should_sign_binary(file_path: Path) -> bool:
        if platform.system() != "Darwin":
            return False
        if not file_path.exists():
            return False
        _, is_macho = BinaryFormat.detect_format(file_path)
        return is_macho

    @staticmethod
    def sign_binary(file_path: Path, use_elevation: bool = False) -> bool:
        if not Signer.should_sign_binary(file_path):
            return True

        cmd = ["codesign", "-fs", "-", str(file_path)]
        if use_elevation:
            cmd = ["sudo", *cmd]
        ok, _ = Signer._run(cmd)
        return ok

    @staticmethod
    def sign_bundle(bundle_path: Path, use_elevation: bool = False) -> bool:
        cmd = ["codesign", "--force", "--deep", "--sign", "-", str(bundle_path)]
        if use_elevation:
            cmd = ["sudo", *cmd]
        ok, _ = Signer._run(cmd)
        return ok

    @staticmethod
    def verify_binary(file_path: Path) -> bool:
        if platform.system() != "Darwin":
            return True
        if not file_path.exists():
            return True
        cmd = ["codesign", "--verify", "--verbose=2", str(file_path)]
        ok, _ = Signer._run(cmd)
        return ok

    @staticmethod
    def verify_bundle(bundle_path: Path) -> bool:
        if platform.system() != "Darwin":
            return True
        cmd = [
            "codesign",
            "--verify",
            "--deep",
            "--strict",
            "--verbose=2",
            str(bundle_path),
        ]
        ok, _ = Signer._run(cmd)
        return ok

    @staticmethod
    def _sign_and_verify_binary(target_ctx: TargetContext, binary_path: Path) -> bool:
        if not Signer.sign_binary(binary_path, SETTINGS.sudo):
            return False
        if target_ctx.in_app_bundle:
            assert target_ctx.bundle_root is not None
            return Signer.verify_bundle(target_ctx.bundle_root)
        return Signer.verify_binary(binary_path)

    @staticmethod
    def _sign_and_verify_bundle(target_ctx: TargetContext, binary_path: Path) -> bool:
        if target_ctx.in_app_bundle:
            assert target_ctx.bundle_root is not None
            if not Signer.sign_bundle(target_ctx.bundle_root, SETTINGS.sudo):
                return False
            return Signer.verify_bundle(target_ctx.bundle_root)

        if not Signer.sign_binary(binary_path, SETTINGS.sudo):
            return False
        return Signer.verify_binary(binary_path)

    @staticmethod
    def apply(
        target_ctx: TargetContext,
        binary_path: Path,
        mutation_scope: MutationScope,
    ) -> Tuple[bool, str]:
        if platform.system() != "Darwin":
            return True, "skip-non-darwin"

        mode = SETTINGS.sign_mode

        if mode == SignMode.SKIP:
            return True, "skip"

        if mode == SignMode.BUNDLE:
            ok = Signer._sign_and_verify_bundle(target_ctx, binary_path)
            return ok, "bundle"

        if mode == SignMode.BINARY:
            ok = Signer._sign_and_verify_binary(target_ctx, binary_path)
            return ok, "binary"

        # AUTO mode: bundle sign only when bundle graph changed.
        if target_ctx.in_app_bundle and mutation_scope == MutationScope.BUNDLE_GRAPH:
            ok = Signer._sign_and_verify_bundle(target_ctx, binary_path)
            return ok, "bundle(auto)"

        ok = Signer._sign_and_verify_binary(target_ctx, binary_path)
        if ok:
            return True, "binary(auto)"

        # Binary sign can fail for app bundles when non-Mach-O resources changed.
        if target_ctx.in_app_bundle:
            console.print(
                "[yellow]binary signing failed, retrying with bundle signing[/yellow]"
            )
            ok = Signer._sign_and_verify_bundle(target_ctx, binary_path)
            return ok, "bundle(auto-fallback)"

        return False, "binary(auto)"


class QuarantineManager:
    """Gatekeeper quarantine handling for local patched targets."""

    ATTR_NAME = "com.apple.quarantine"

    @staticmethod
    def _run(cmd: List[str]) -> Tuple[int, str]:
        console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
        result = subprocess.run(cmd, capture_output=True, text=True)
        output = (result.stdout or "") + (result.stderr or "")
        return result.returncode, output

    @staticmethod
    def _with_sudo(cmd: List[str], use_elevation: bool) -> List[str]:
        if use_elevation:
            return ["sudo", *cmd]
        return cmd

    @staticmethod
    def _has_quarantine(path: Path) -> bool:
        cmd = ["xattr", "-p", QuarantineManager.ATTR_NAME, str(path)]
        cmd = QuarantineManager._with_sudo(cmd, SETTINGS.sudo)
        result = subprocess.run(cmd, capture_output=True, text=True)
        return result.returncode == 0

    @staticmethod
    def clear_for_target(
        target_ctx: TargetContext, binary_path: Path
    ) -> Tuple[bool, str]:
        if platform.system() != "Darwin":
            return True, "skip-non-darwin"

        target_path = target_ctx.bundle_root if target_ctx.in_app_bundle else binary_path
        if target_path is None:
            return True, "skip-no-target"

        cmd = ["xattr"]
        if target_path.is_dir():
            cmd.append("-r")
        cmd.extend(["-d", QuarantineManager.ATTR_NAME, str(target_path)])
        cmd = QuarantineManager._with_sudo(cmd, SETTINGS.sudo)

        code, output = QuarantineManager._run(cmd)
        if code != 0 and output.strip():
            console.print(f"[yellow]{output.strip()}[/yellow]")

        probe_paths: List[Path] = [binary_path]
        if target_ctx.in_app_bundle and target_ctx.bundle_root is not None:
            probe_paths.append(target_ctx.bundle_root)

        remaining = [path for path in probe_paths if QuarantineManager._has_quarantine(path)]
        if remaining:
            rendered = ", ".join(str(path) for path in remaining)
            return False, f"present ({rendered})"

        if code == 0:
            return True, "cleared"
        return True, "already-clear-or-partial"


class StateManifest:
    """Tiny state file for operation visibility/debugging."""

    VERSION = 1

    @staticmethod
    def write(
        manifest_path: Path,
        operation: str,
        target_ctx: TargetContext,
        target_binary: Path,
        artifacts: ArtifactPaths,
        mutation: MutationTracker,
        signing_scope: str,
        config_mode: Optional[ConfigMode] = None,
    ) -> None:
        payload: Dict[str, Any] = {
            "version": StateManifest.VERSION,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "operation": operation,
            "target_binary": str(target_binary),
            "bundle_root": (
                str(target_ctx.bundle_root) if target_ctx.bundle_root else None
            ),
            "artifact_layout": SETTINGS.artifact_layout.value,
            "sign_mode": SETTINGS.sign_mode.value,
            "signing_scope": signing_scope,
            "mutation": {
                "binary_mutated": mutation.binary_mutated,
                "backup_created": mutation.backup_created,
                "dylib_changed": mutation.dylib_changed,
                "config_changed": mutation.config_changed,
                "output_created": mutation.output_created,
                "scope": mutation.scope(target_ctx.in_app_bundle).value,
            },
            "artifacts": {
                "state_root": str(artifacts.state_root),
                "backup_path": str(artifacts.backup_path),
                "config_path": str(artifacts.config_path),
                "manifest_path": str(artifacts.manifest_path),
            },
        }
        if config_mode is not None:
            payload["config_mode"] = config_mode.value

        content = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        try:
            FileOperations.write_text_file_if_changed(
                manifest_path,
                content,
                use_elevation=SETTINGS.sudo,
            )
        except Exception as exc:
            console.print(f"[yellow]warning: failed to write manifest: {exc}[/yellow]")


def should_write_manifest(target_ctx: TargetContext) -> bool:
    # In-bundle state churn would force full bundle re-sign every run.
    if (
        target_ctx.in_app_bundle
        and SETTINGS.artifact_layout == ArtifactLayout.BUNDLE_HIDDEN
    ):
        return False
    return True


class P1llxRunner:
    """p1llx command execution utilities."""

    @staticmethod
    def find_p1llx() -> Path:
        script_dir = Path(__file__).parent
        p1llx_path = script_dir.parent / "build-release" / "bin" / "p1llx"
        if not p1llx_path.exists():
            raise FileNotFoundError(f"p1llx not found at {p1llx_path}")
        return p1llx_path

    @staticmethod
    def run_p1llx(cmd_args: List[str], sudo: bool = False) -> bool:
        p1llx_path = P1llxRunner.find_p1llx()
        cmd = [str(p1llx_path), *cmd_args]
        if sudo:
            cmd = ["sudo", *cmd]

        console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
        result = subprocess.run(cmd, text=True)
        if result.returncode != 0:
            console.print(
                f"[red]p1llx failed with exit code: {result.returncode}[/red]"
            )
            return False
        console.print("[green]✓ p1llx completed successfully[/green]")
        return True


class InsertLibraryRunner:
    """w1tool insert-library command execution utilities."""

    @staticmethod
    def find_w1tool() -> Path:
        script_dir = Path(__file__).parent
        w1tool_path = script_dir.parent / "build-release" / "bin" / "w1tool"
        if not w1tool_path.exists():
            raise FileNotFoundError(f"w1tool not found at {w1tool_path}")
        return w1tool_path

    @staticmethod
    def run_insert_library(cmd_args: List[str], sudo: bool = False) -> bool:
        w1tool_path = InsertLibraryRunner.find_w1tool()
        cmd = [str(w1tool_path), "insert-library", *cmd_args]
        if sudo:
            cmd = ["sudo", *cmd]

        console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
        result = subprocess.run(cmd, text=True)
        if result.returncode != 0:
            console.print(
                f"[red]w1tool insert-library failed with exit code: {result.returncode}[/red]"
            )
            return False
        console.print("[green]✓ w1tool insert-library completed successfully[/green]")
        return True


class P01s0nManager:
    """p01s0n dylib and config deployment utilities."""

    @staticmethod
    def find_default_dylib() -> Path:
        script_dir = Path(__file__).parent
        p01s0n_path = script_dir.parent / "build-release" / "lib" / "p01s0n.dylib"
        if not p01s0n_path.exists():
            raise FileNotFoundError(f"p01s0n.dylib not found at {p01s0n_path}")
        return p01s0n_path

    @staticmethod
    def deploy_dylib(source_path: Path, target_path: Path) -> bool:
        return FileOperations.copy_file_if_changed(
            source_path, target_path, SETTINGS.sudo
        )

    @staticmethod
    def write_config(config_path: Path, cure_script: Path, verbose_level: int) -> bool:
        lines = [f"script={cure_script}"]
        if verbose_level > 0:
            lines.append(f"verbose={verbose_level}")
        content = "\n".join(lines) + "\n"
        return FileOperations.write_text_file_if_changed(
            config_path, content, SETTINGS.sudo
        )


def setup_logging(verbose: int = 0) -> None:
    levels = [logging.WARNING, logging.INFO, logging.DEBUG]
    level = levels[min(verbose, len(levels) - 1)]
    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=[RichHandler(console=console, rich_tracebacks=True)],
    )


def ensure_existing_path(path: Path, label: str) -> Path:
    resolved = path.expanduser().resolve(strict=False)
    if not resolved.exists():
        console.print(f"[red]{label} not found: {path}[/red]")
        raise typer.Exit(1)
    return resolved


def resolve_optional_path(path: Optional[str]) -> Optional[Path]:
    if path is None:
        return None
    return Path(path).expanduser().resolve(strict=False)


def print_operation_panel(title: str, lines: List[str]) -> None:
    body = "\n".join(lines)
    console.print(Panel(f"[bold]{title}[/bold]\n{body}"))


@app.callback()
def main_callback(
    sudo: bool = typer.Option(
        False, "--sudo", help="run underlying commands with sudo"
    ),
    verbose: int = typer.Option(
        0, "-v", "--verbose", count=True, help="increase verbosity"
    ),
    sign_mode: SignMode = typer.Option(
        SignMode.AUTO,
        "--sign-mode",
        case_sensitive=False,
        help="codesigning mode: auto, binary, bundle, skip",
    ),
    artifact_layout: ArtifactLayout = typer.Option(
        ArtifactLayout.BUNDLE_HIDDEN,
        "--artifact-layout",
        case_sensitive=False,
        help="artifact layout policy: bundle-hidden or external",
    ),
    artifact_root: Optional[str] = typer.Option(
        None,
        "--artifact-root",
        help="root directory for artifact layout external",
    ),
) -> None:
    SETTINGS.sudo = sudo
    SETTINGS.verbose = verbose
    SETTINGS.sign_mode = sign_mode
    SETTINGS.artifact_layout = artifact_layout
    SETTINGS.artifact_root = resolve_optional_path(artifact_root)

    setup_logging(verbose)

    if verbose > 0:
        console.print(f"[dim]verbose level: {verbose}[/dim]")
    if sudo:
        console.print("[dim]sudo mode enabled[/dim]")
    if verbose > 0:
        console.print(
            f"[dim]sign_mode={sign_mode.value} artifact_layout={artifact_layout.value}[/dim]"
        )


@app.command()
def auto_cure(
    cure_script: str = typer.Option(..., "-c", "--cure", help="cure script path"),
    input_file: str = typer.Option(..., "-i", "--input", help="input file path"),
    output_file: Optional[str] = typer.Option(
        None, "-o", "--output", help="output file path"
    ),
    platform_override: Optional[str] = typer.Option(
        None,
        "-p",
        "--platform",
        help="platform override (example: darwin:arm64)",
    ),
    no_backup: bool = typer.Option(
        False, "--no-backup", help="disable backup creation"
    ),
) -> None:
    setup_logging(SETTINGS.verbose)

    input_path = ensure_existing_path(Path(input_file), "input file")
    cure_path = ensure_existing_path(Path(cure_script), "cure script")
    output_path = resolve_optional_path(output_file)

    if output_path and input_path.resolve() == output_path.resolve():
        console.print("[red]input and output cannot be the same file[/red]")
        raise typer.Exit(1)

    target_file = output_path if output_path else input_path
    target_exists_before = target_file.exists()
    target_ctx = TargetInspector.context_for_binary(target_file)
    artifacts = ArtifactPlanner.plan(target_ctx, input_path.name)

    fmt, _ = BinaryFormat.detect_format(input_path)
    print_operation_panel(
        "d0ct0r auto-cure",
        [
            f"input: {input_path}",
            f"output: {target_file}",
            f"script: {cure_path}",
            f"format: {fmt}",
            f"bundle_target: {target_ctx.bundle_root if target_ctx.bundle_root else 'none'}",
        ],
    )

    original_permissions = stat.S_IMODE(input_path.stat().st_mode)
    mutation = MutationTracker(
        binary_mutated=True,
        output_created=target_ctx.in_app_bundle and not target_exists_before,
    )

    if not no_backup and BackupManager.should_use_backup(input_path, output_path):
        backup_path, backup_created = BackupManager.create_backup(
            input_path,
            artifacts.backup_path,
            force=False,
            use_elevation=SETTINGS.sudo,
        )
        mutation.backup_created = backup_created
        actual_input = backup_path
    else:
        actual_input = input_path

    cmd_args: List[str] = []
    if SETTINGS.verbose > 0:
        cmd_args.append("-" + "v" * SETTINGS.verbose)

    cmd_args.extend(["cure", "-c", str(cure_path), "-i", str(actual_input)])

    if output_path:
        cmd_args.extend(["-o", str(output_path)])
    elif actual_input != input_path:
        # Preserve backup by forcing output back to original target path.
        cmd_args.extend(["-o", str(input_path)])

    if platform_override:
        cmd_args.extend(["-p", platform_override])

    if not P1llxRunner.run_p1llx(cmd_args, SETTINGS.sudo):
        raise typer.Exit(1)

    sign_ok, signing_scope = Signer.apply(
        target_ctx,
        target_file,
        mutation.scope(target_ctx.in_app_bundle),
    )
    if not sign_ok:
        console.print("[red]signing/verification failed[/red]")
        raise typer.Exit(1)

    if not FileOperations.set_permissions(
        target_file, original_permissions, SETTINGS.sudo
    ):
        console.print("[yellow]warning: could not restore permissions[/yellow]")

    if should_write_manifest(target_ctx):
        StateManifest.write(
            artifacts.manifest_path,
            operation="auto-cure",
            target_ctx=target_ctx,
            target_binary=target_file,
            artifacts=artifacts,
            mutation=mutation,
            signing_scope=signing_scope,
        )

    quarantine_ok, quarantine_status = QuarantineManager.clear_for_target(
        target_ctx, target_file
    )
    if not quarantine_ok:
        console.print(
            f"[red]failed to clear quarantine attribute ({quarantine_status})[/red]"
        )
        raise typer.Exit(1)
    if SETTINGS.verbose > 0:
        console.print(f"[dim]quarantine: {quarantine_status}[/dim]")

    console.print(f"[green]✓ auto-cure completed (signing: {signing_scope})[/green]")


@app.command()
def cure(
    cure_script: str = typer.Option(..., "-c", "--cure", help="cure script path"),
    input_file: str = typer.Option(..., "-i", "--input", help="input file path"),
    output_file: Optional[str] = typer.Option(
        None, "-o", "--output", help="output file path"
    ),
    platform_override: Optional[str] = typer.Option(
        None, "-p", "--platform", help="platform override"
    ),
) -> None:
    cmd_args: List[str] = []
    if SETTINGS.verbose > 0:
        cmd_args.append("-" + "v" * SETTINGS.verbose)

    cmd_args.extend(["cure", "-c", cure_script, "-i", input_file])
    if output_file:
        cmd_args.extend(["-o", output_file])
    if platform_override:
        cmd_args.extend(["-p", platform_override])

    if not P1llxRunner.run_p1llx(cmd_args, SETTINGS.sudo):
        raise typer.Exit(1)


@app.command()
def patch(
    address: str = typer.Option(..., "--address", help="address to patch (hex)"),
    replace: str = typer.Option(..., "--replace", help="replacement bytes (hex)"),
    input_file: str = typer.Option(..., "-i", "--input", help="input file path"),
    output_file: Optional[str] = typer.Option(
        None, "-o", "--output", help="output file path"
    ),
) -> None:
    cmd_args: List[str] = []
    if SETTINGS.verbose > 0:
        cmd_args.append("-" + "v" * SETTINGS.verbose)

    cmd_args.extend(
        ["patch", f"--address={address}", f"--replace={replace}", "-i", input_file]
    )
    if output_file:
        cmd_args.extend(["-o", output_file])

    if not P1llxRunner.run_p1llx(cmd_args, SETTINGS.sudo):
        raise typer.Exit(1)


@app.command()
def poison(
    cure_script: str = typer.Option(..., "-c", "--cure", help="cure script path"),
    spawn: bool = typer.Option(False, "-s", "--spawn", help="spawn target binary"),
    pid: Optional[int] = typer.Option(None, "--pid", help="target process pid"),
    process_name: Optional[str] = typer.Option(
        None, "--process-name", help="target process name"
    ),
    suspended: bool = typer.Option(
        False, "--suspended", help="start in suspended mode"
    ),
    args: Optional[List[str]] = typer.Argument(None, help="target binary and args"),
) -> None:
    cmd_args: List[str] = []
    if SETTINGS.verbose > 0:
        cmd_args.append("-" + "v" * SETTINGS.verbose)

    cmd_args.extend(["poison", "-c", cure_script])

    if spawn:
        cmd_args.append("-s")
    elif pid:
        cmd_args.extend(["--pid", str(pid)])
    elif process_name:
        cmd_args.extend(["--process-name", process_name])
    else:
        console.print(
            "[red]must specify target: --spawn, --pid, or --process-name[/red]"
        )
        raise typer.Exit(1)

    if suspended:
        cmd_args.append("--suspended")
    if args:
        cmd_args.extend(args)

    if not P1llxRunner.run_p1llx(cmd_args, SETTINGS.sudo):
        raise typer.Exit(1)


@app.command()
def insert_poison(
    input_file: str = typer.Option(..., "-i", "--input", help="input file path"),
    output_file: Optional[str] = typer.Option(
        None, "-o", "--output", help="output file path"
    ),
    cure_script: Optional[str] = typer.Option(
        None,
        "-c",
        "--cure",
        help="cure script path (used by config-mode=file or env guidance)",
    ),
    poison_lib: Optional[str] = typer.Option(
        None,
        "-L",
        "--poison-lib",
        help="custom dylib to inject (default: p01s0n.dylib)",
    ),
    no_backup: bool = typer.Option(
        False, "--no-backup", help="disable backup creation"
    ),
    config_mode: ConfigMode = typer.Option(
        ConfigMode.ENV,
        "--config-mode",
        case_sensitive=False,
        help="configuration mode: env, file, none",
    ),
    config_path: Optional[str] = typer.Option(
        None,
        "--config-path",
        help="path for p01s0n config file (used only with --config-mode file)",
    ),
    poison_import_path: Optional[str] = typer.Option(
        None,
        "--poison-import-path",
        help="override load command install name/path",
    ),
) -> None:
    setup_logging(SETTINGS.verbose)

    if platform.system() != "Darwin":
        console.print("[red]insert-poison is only supported on macOS[/red]")
        raise typer.Exit(1)

    input_path = ensure_existing_path(Path(input_file), "input file")
    output_path = resolve_optional_path(output_file)

    if output_path and input_path.resolve() == output_path.resolve():
        console.print("[red]input and output cannot be the same file[/red]")
        raise typer.Exit(1)

    if config_mode == ConfigMode.FILE and not cure_script:
        console.print("[red]--config-mode file requires --cure[/red]")
        raise typer.Exit(1)

    if config_mode != ConfigMode.FILE and config_path:
        console.print("[red]--config-path is only valid with --config-mode file[/red]")
        raise typer.Exit(1)

    resolved_cure_script: Optional[Path] = None
    if cure_script:
        resolved_cure_script = ensure_existing_path(Path(cure_script), "cure script")

    fmt, is_macho = BinaryFormat.detect_format(input_path)
    if not is_macho:
        console.print(f"[red]insert-poison requires mach-o binary, got: {fmt}[/red]")
        raise typer.Exit(1)

    target_file = output_path if output_path else input_path
    target_exists_before = target_file.exists()
    target_ctx = TargetInspector.context_for_binary(target_file)
    artifacts = ArtifactPlanner.plan(target_ctx, input_path.name)

    if poison_lib:
        poison_source = ensure_existing_path(Path(poison_lib), "custom poison library")
    else:
        poison_source = P01s0nManager.find_default_dylib()

    dylib_target = artifacts.dylib_dir / poison_source.name
    dylib_import_path = (
        poison_import_path
        if poison_import_path
        else ArtifactPlanner.install_name_for_dylib(target_ctx, dylib_target)
    )

    print_operation_panel(
        "d0ct0r insert-poison",
        [
            f"input: {input_path}",
            f"output: {target_file}",
            f"format: {fmt}",
            f"bundle_target: {target_ctx.bundle_root if target_ctx.bundle_root else 'none'}",
            f"poison dylib source: {poison_source}",
            f"poison dylib target: {dylib_target}",
            f"dylib import path: {dylib_import_path}",
            f"config mode: {config_mode.value}",
        ],
    )

    original_permissions = stat.S_IMODE(input_path.stat().st_mode)
    mutation = MutationTracker(
        binary_mutated=True,
        output_created=target_ctx.in_app_bundle and not target_exists_before,
    )

    if not no_backup and BackupManager.should_use_backup(input_path, output_path):
        backup_path, backup_created = BackupManager.create_backup(
            input_path,
            artifacts.backup_path,
            force=False,
            use_elevation=SETTINGS.sudo,
        )
        mutation.backup_created = backup_created
        actual_input = backup_path
    else:
        actual_input = input_path

    cmd_args: List[str] = ["--strip-codesig", "--all-yes"]
    if output_path:
        cmd_args.extend([dylib_import_path, str(actual_input), str(output_path)])
    else:
        cmd_args.extend(
            ["--overwrite", dylib_import_path, str(actual_input), str(target_file)]
        )

    if not InsertLibraryRunner.run_insert_library(cmd_args, SETTINGS.sudo):
        raise typer.Exit(1)

    try:
        mutation.dylib_changed = P01s0nManager.deploy_dylib(poison_source, dylib_target)
    except Exception as exc:
        console.print(f"[red]failed to deploy poison dylib: {exc}[/red]")
        raise typer.Exit(1)

    effective_config_path: Optional[Path] = None
    if config_mode == ConfigMode.FILE:
        effective_config_path = (
            Path(config_path).expanduser().resolve(strict=False)
            if config_path
            else artifacts.config_path
        )
        assert resolved_cure_script is not None
        try:
            mutation.config_changed = P01s0nManager.write_config(
                effective_config_path,
                resolved_cure_script,
                SETTINGS.verbose,
            )
        except Exception as exc:
            console.print(f"[red]failed to write config file: {exc}[/red]")
            raise typer.Exit(1)

    sign_ok, signing_scope = Signer.apply(
        target_ctx,
        target_file,
        mutation.scope(target_ctx.in_app_bundle),
    )
    if not sign_ok:
        console.print("[red]signing/verification failed[/red]")
        raise typer.Exit(1)

    if not FileOperations.set_permissions(
        target_file, original_permissions, SETTINGS.sudo
    ):
        console.print("[yellow]warning: could not restore permissions[/yellow]")

    if should_write_manifest(target_ctx):
        StateManifest.write(
            artifacts.manifest_path,
            operation="insert-poison",
            target_ctx=target_ctx,
            target_binary=target_file,
            artifacts=artifacts,
            mutation=mutation,
            signing_scope=signing_scope,
            config_mode=config_mode,
        )

    quarantine_ok, quarantine_status = QuarantineManager.clear_for_target(
        target_ctx, target_file
    )
    if not quarantine_ok:
        console.print(
            f"[red]failed to clear quarantine attribute ({quarantine_status})[/red]"
        )
        raise typer.Exit(1)
    if SETTINGS.verbose > 0:
        console.print(f"[dim]quarantine: {quarantine_status}[/dim]")

    console.print(
        f"[green]✓ insert-poison completed (signing: {signing_scope})[/green]"
    )

    if config_mode == ConfigMode.ENV:
        if resolved_cure_script:
            console.print("[dim]env mode selected; no config file was written[/dim]")
            console.print(
                "[dim]set POISON_CURE/POISON_VERBOSE when launching target process:[/dim]"
            )
            console.print(
                f"[dim]POISON_CURE='{resolved_cure_script}' POISON_VERBOSE='{SETTINGS.verbose}' <launch command>[/dim]"
            )
        else:
            console.print(
                "[dim]env mode selected without --cure; ensure POISON_CURE is set at runtime[/dim]"
            )
    elif config_mode == ConfigMode.NONE:
        console.print("[dim]config mode none; no config/env guidance emitted[/dim]")
    elif effective_config_path is not None:
        console.print(f"[dim]config file path: {effective_config_path}[/dim]")


if __name__ == "__main__":
    app()
