"""Process lifecycle helpers (process groups, pipe drains, SIGTERM->SIGKILL) and QEMU no-FPU probing."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Callable, Mapping, Optional, Sequence, TypeVar

from .config import MissingToolError

T = TypeVar("T")

PANIC_MARKERS = (
    "panic:",
    "runtime error:",
    "fatal error:",
)

QEMU_SIGNAL_MARKERS = (
    "uncaught target signal",
    "Illegal instruction",
    "SIGILL",
    "SIGFPE",
    "SIGSEGV",
)

PREFERRED_NO_FPU_CPUS = ("24KEc", "24Kc", "M14Kc", "4KEc")
_MAX_CAPTURE_CHARS = 2 * 1024 * 1024  # 2 MiB cap per stream

_QEMU_CACHE: dict[str, "QemuConfig"] = {}


@dataclass(frozen=True)
class QemuConfig:
    """Resolved QEMU MIPS user-mode emulator and probed no-FPU CPU model."""

    binary: str
    cpu_args: tuple[str, ...]
    cpu_model: str
    no_fpu_enforced: bool


def parse_qemu_cpu_help(output: str) -> Optional[str]:
    """Parse `qemu-mipsel -cpu help` output and select preferred no-FPU CPU by exact token."""
    tokens = set(re.findall(r"[A-Za-z0-9_+-]+", output))
    for model in PREFERRED_NO_FPU_CPUS:
        if model in tokens:
            return model
    return None


def probe_qemu_config(qemu_bin: str) -> QemuConfig:
    """Probe `qemu-mipsel -cpu help` for a no-FPU MIPS32r2 model (24KEc -> 24Kc -> M14Kc -> 4KEc)."""
    if not qemu_bin or not os.path.isfile(qemu_bin) or not os.access(qemu_bin, os.X_OK):
        raise MissingToolError(f"QEMU binary is missing or not executable: {qemu_bin!r}")
    abs_bin = os.path.abspath(qemu_bin)
    if abs_bin in _QEMU_CACHE:
        return _QEMU_CACHE[abs_bin]

    res = run_cli([abs_bin, "-cpu", "help"], timeout=5.0)
    model = parse_qemu_cpu_help(res.stdout + "\n" + res.stderr)
    if model:
        cfg = QemuConfig(
            binary=abs_bin,
            cpu_args=("-cpu", model),
            cpu_model=model,
            no_fpu_enforced=True,
        )
    else:
        cfg = QemuConfig(
            binary=abs_bin,
            cpu_args=(),
            cpu_model="default",
            no_fpu_enforced=False,
        )
    _QEMU_CACHE[abs_bin] = cfg
    return cfg


def build_client_cmd(
    binary: str,
    args: Sequence[str],
    qemu_cfg: Optional[QemuConfig] = None,
) -> list[str]:
    """Build client command line, prepending QEMU + no-FPU CPU args when executing MIPS binaries."""
    if qemu_cfg is not None:
        return [qemu_cfg.binary, *qemu_cfg.cpu_args, binary, *args]
    return [binary, *args]


def check_output_for_crashes(text: str, *, qemu: bool = False, context: str = "") -> None:
    """Assert that combined stdout/stderr contains zero Go panics or QEMU signal traps."""
    for marker in PANIC_MARKERS:
        if marker in text:
            raise AssertionError(
                f"Detected Go crash marker {marker!r} {context}:\n{text[-2000:]}"
            )
    if qemu:
        for marker in QEMU_SIGNAL_MARKERS:
            if marker in text:
                raise AssertionError(
                    f"Detected QEMU/MIPS signal crash marker {marker!r} {context}:\n{text[-2000:]}"
                )


@dataclass(frozen=True)
class CliResult:
    """Result of a one-shot CLI invocation."""

    returncode: int
    stdout: str
    stderr: str
    elapsed_s: float
    cmd: tuple[str, ...]

    @property
    def combined(self) -> str:
        return self.stdout + ("\n" if self.stdout and self.stderr else "") + self.stderr

    def assert_no_panic(self, *, qemu: bool = False) -> None:
        check_output_for_crashes(
            self.combined,
            qemu=qemu,
            context=f"running {' '.join(self.cmd)}",
        )


def _kill_pgid_best_effort(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            pass


def run_cli(
    cmd: Sequence[str],
    *,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[str] = None,
    timeout: float = 15.0,
) -> CliResult:
    """Run a one-shot CLI command in its own process group with guaranteed timeout cleanup."""
    t0 = time.monotonic()
    proc = subprocess.Popen(
        list(cmd),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(env) if env is not None else None,
        cwd=cwd,
        start_new_session=True,
    )
    try:
        out_b, err_b = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_pgid_best_effort(proc.pid, signal.SIGTERM)
        try:
            out_b, err_b = proc.communicate(timeout=2.0)
        except subprocess.TimeoutExpired:
            _kill_pgid_best_effort(proc.pid, signal.SIGKILL)
            out_b, err_b = proc.communicate(timeout=2.0)
        raise AssertionError(
            f"CLI command timed out after {timeout}s: {' '.join(cmd)}\n"
            f"stdout={out_b.decode('utf-8', 'replace')[-1000:]}\n"
            f"stderr={err_b.decode('utf-8', 'replace')[-1000:]}"
        )
    elapsed = time.monotonic() - t0
    return CliResult(
        returncode=proc.returncode,
        stdout=out_b.decode("utf-8", errors="replace"),
        stderr=err_b.decode("utf-8", errors="replace"),
        elapsed_s=elapsed,
        cmd=tuple(cmd),
    )


class ManagedProcess:
    """Long-running daemon subprocess with non-blocking pipe drains and process-group teardown."""

    def __init__(
        self,
        cmd: Sequence[str],
        *,
        env: Optional[Mapping[str, str]] = None,
        cwd: Optional[str] = None,
    ) -> None:
        self.cmd = tuple(cmd)
        self._lock = threading.Lock()
        self._stdout_chunks: list[str] = []
        self._stderr_chunks: list[str] = []
        self._stdout_len = 0
        self._stderr_len = 0
        self._stopped = False

        self.proc = subprocess.Popen(
            list(cmd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env) if env is not None else None,
            cwd=cwd,
            start_new_session=True,
        )
        self._t_out = threading.Thread(
            target=self._drain,
            args=(self.proc.stdout, True),
            daemon=True,
        )
        self._t_err = threading.Thread(
            target=self._drain,
            args=(self.proc.stderr, False),
            daemon=True,
        )
        self._t_out.start()
        self._t_err.start()

    def _drain(self, stream, is_stdout: bool) -> None:
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                with self._lock:
                    if is_stdout:
                        if self._stdout_len < _MAX_CAPTURE_CHARS:
                            self._stdout_chunks.append(text)
                            self._stdout_len += len(text)
                    else:
                        if self._stderr_len < _MAX_CAPTURE_CHARS:
                            self._stderr_chunks.append(text)
                            self._stderr_len += len(text)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    @property
    def pid(self) -> int:
        return self.proc.pid

    def poll(self) -> Optional[int]:
        return self.proc.poll()

    @property
    def returncode(self) -> Optional[int]:
        return self.proc.returncode

    def is_running(self) -> bool:
        return self.proc.poll() is None

    @property
    def stdout_text(self) -> str:
        with self._lock:
            return "".join(self._stdout_chunks)

    @property
    def stderr_text(self) -> str:
        with self._lock:
            return "".join(self._stderr_chunks)

    @property
    def combined_output(self) -> str:
        out = self.stdout_text
        err = self.stderr_text
        return out + ("\n" if out and err else "") + err

    def wait(self, timeout: Optional[float] = None) -> int:
        rc = self.proc.wait(timeout=timeout)
        self._t_out.join(timeout=1.0)
        self._t_err.join(timeout=1.0)
        return rc

    def stop(self, sig: int = signal.SIGTERM, timeout: float = 5.0) -> int:
        """Terminate process group gracefully (SIGTERM -> SIGKILL fallback) and join pipe drains."""
        if self.proc.poll() is None:
            _kill_pgid_best_effort(self.proc.pid, sig)
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                _kill_pgid_best_effort(self.proc.pid, signal.SIGKILL)
                try:
                    self.proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
        self._t_out.join(timeout=1.5)
        self._t_err.join(timeout=1.5)
        self._stopped = True
        return self.proc.returncode if self.proc.returncode is not None else -1

    def assert_no_panic(self, *, qemu: bool = False) -> None:
        check_output_for_crashes(
            self.combined_output,
            qemu=qemu,
            context=f"daemon {' '.join(self.cmd)}",
        )

    def __enter__(self) -> "ManagedProcess":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def stop_and_assert_clean(
    proc: ManagedProcess,
    *,
    qemu: bool = False,
    expect_zero_exit: bool = True,
    timeout: float = 5.0,
) -> int:
    """Stop a ManagedProcess with SIGTERM, check for zero panics, and verify exit code."""
    rc = proc.stop(sig=signal.SIGTERM, timeout=timeout)
    proc.assert_no_panic(qemu=qemu)
    if expect_zero_exit and rc != 0:
        # QEMU user-mode occasionally translates clean SIGTERM exit or propagates -15 if unmasked;
        # for native Go binaries, clean SIGTERM handling MUST exit 0 per PROJECT.md Contract #6.
        if not (qemu and rc in (0, -signal.SIGTERM, 128 + signal.SIGTERM)):
            raise AssertionError(
                f"Expected clean exit code 0 on SIGTERM for {' '.join(proc.cmd)}, got rc={rc}\n"
                f"stdout={proc.stdout_text[-1500:]}\nstderr={proc.stderr_text[-1500:]}"
            )
    return rc


def wait_until(
    predicate: Callable[[], T],
    *,
    timeout: float = 12.0,
    interval: float = 0.2,
    desc: str = "condition",
) -> T:
    """Poll predicate() until it returns a truthy value or raise AssertionError on timeout."""
    deadline = time.monotonic() + timeout
    last_exc: Optional[Exception] = None
    while True:
        try:
            val = predicate()
            if val:
                return val
        except Exception as exc:
            last_exc = exc
        if time.monotonic() >= deadline:
            extra = f" (last error: {type(last_exc).__name__}: {last_exc})" if last_exc else ""
            raise AssertionError(f"Timed out after {timeout:.1f}s waiting for {desc}{extra}")
        time.sleep(interval)
