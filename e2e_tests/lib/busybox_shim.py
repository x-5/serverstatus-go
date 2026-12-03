"""Hostile BusyBox/OpenWrt PATH attack harness and read-only directory context manager."""

from __future__ import annotations

import os
import shutil
import tempfile
from typing import Mapping, Optional, Sequence


class BusyBoxShim:
    """Constructs a hostile BusyBox-like PATH lacking `ss` and with failing `ps`/`df` stubs.

    Logs any invocation of `ps`, `df`, or optional broken `vnstat` to `calls.log` so tests can
    verify pure `/proc` + `statfs` collection (zero shell-outs, solving upstream Issue #361).
    """

    def __init__(self, *, broken_vnstat_mode: str = "none") -> None:
        if broken_vnstat_mode not in ("none", "malformed_json", "exit_fail"):
            raise ValueError(f"Unsupported broken_vnstat_mode: {broken_vnstat_mode!r}")
        self.broken_vnstat_mode = broken_vnstat_mode
        self._tmpdir: Optional[str] = None
        self.bin_dir: str = ""
        self.calls_log_path: str = ""

    def __enter__(self) -> "BusyBoxShim":
        self._tmpdir = tempfile.mkdtemp(prefix="ssr_e2e_busybox_")
        self.bin_dir = os.path.join(self._tmpdir, "bin")
        os.makedirs(self.bin_dir, exist_ok=True)
        self.calls_log_path = os.path.join(self._tmpdir, "calls.log")
        # Create empty calls log upfront
        with open(self.calls_log_path, "w", encoding="utf-8"):
            pass

        # Symlink sh and wc so /bin/sh pipelines (if any broken code tried) still execute stubs
        for tool in ("sh", "wc"):
            real_path = shutil.which(tool)
            if real_path:
                os.symlink(real_path, os.path.join(self.bin_dir, tool))

        # Failing BusyBox `ps` stub (rejects GNU `-ef` / `-eLf`)
        self._write_stub(
            "ps",
            f'#!/bin/sh\necho "ps $*" >> "{self.calls_log_path}"\n'
            'echo "BusyBox v1.36.1: ps: unrecognized option" >&2\n'
            "exit 1\n",
        )
        # Failing BusyBox `df` stub (rejects GNU `-Tlm --total -t ...`)
        self._write_stub(
            "df",
            f'#!/bin/sh\necho "df $*" >> "{self.calls_log_path}"\n'
            'echo "BusyBox v1.36.1: df: unrecognized option" >&2\n'
            "exit 1\n",
        )
        # Intentionally DO NOT provide `ss`!

        if self.broken_vnstat_mode == "malformed_json":
            self._write_stub(
                "vnstat",
                f'#!/bin/sh\necho "vnstat $*" >> "{self.calls_log_path}"\n'
                'printf "{broken_json"\n'
                "exit 0\n",
            )
        elif self.broken_vnstat_mode == "exit_fail":
            self._write_stub(
                "vnstat",
                f'#!/bin/sh\necho "vnstat $*" >> "{self.calls_log_path}"\n'
                'echo "vnstat: database error" >&2\n'
                "exit 1\n",
            )
        return self

    def _write_stub(self, name: str, script: str) -> None:
        path = os.path.join(self.bin_dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(script)
        os.chmod(path, 0o755)

    def env_with_stripped_path(
        self,
        extra_env: Optional[Mapping[str, str]] = None,
    ) -> dict[str, str]:
        """Return minimal environment with PATH restricted strictly to the BusyBox shim dir."""
        env: dict[str, str] = {"PATH": self.bin_dir}
        if extra_env:
            env.update(extra_env)
            env["PATH"] = self.bin_dir
        return env

    def calls_log_contents(self) -> str:
        if not self.calls_log_path or not os.path.isfile(self.calls_log_path):
            return ""
        with open(self.calls_log_path, "r", encoding="utf-8") as fh:
            return fh.read()

    def cleanup(self) -> None:
        if self._tmpdir and os.path.isdir(self._tmpdir):
            shutil.rmtree(self._tmpdir, ignore_errors=True)
            self._tmpdir = None

    def __exit__(self, exc_type, exc, tb) -> None:
        self.cleanup()


class ReadOnlyDir:
    """Context manager creating a temporary 0o555 directory and restoring 0o755 before rmtree."""

    def __init__(self, *, prefix: str = "ssr_e2e_ro_") -> None:
        self._prefix = prefix
        self.path: str = ""

    def __enter__(self) -> str:
        self.path = tempfile.mkdtemp(prefix=self._prefix)
        os.chmod(self.path, 0o555)
        return self.path

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.path and os.path.isdir(self.path):
            try:
                os.chmod(self.path, 0o755)
            except OSError:
                pass
            shutil.rmtree(self.path, ignore_errors=True)
            self.path = ""


class TemporarySysIdGuard:
    """Snapshots ambient sys_id fallback paths before a test and unlinks any newly created ones on exit.

    Guards `/tmp/.server_status_sys_id` (and `/etc/stat_client_sys_id` if writable, e.g. under root)
    so Router Edition runs in read-only or default CWDs never leak host state across tests.
    """

    DEFAULT_PATHS: tuple[str, ...] = (
        "/tmp/.server_status_sys_id",
        "/etc/stat_client_sys_id",
    )

    def __init__(self, paths: Optional[Sequence[str]] = None) -> None:
        self.paths: tuple[str, ...] = tuple(paths) if paths is not None else self.DEFAULT_PATHS
        self._existed_before: dict[str, bool] = {}

    def __enter__(self) -> "TemporarySysIdGuard":
        self._existed_before = {p: os.path.exists(p) for p in self.paths}
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        for p, existed in self._existed_before.items():
            if not existed and os.path.isfile(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass
