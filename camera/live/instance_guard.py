#!/usr/bin/env python3
"""Single-instance flock guard and runtime code-fingerprint staleness monitor for live daemon."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import threading
import time
from typing import Any, Callable, Optional
import urllib.error
import urllib.request

WATCHED_RUNTIME_FILES: tuple[str, ...] = (
    "camera/live/blend.py",
    "camera/live/daemon.py",
    "camera/live/features.py",
    "camera/live/interp.py",
    "camera/live/models.py",
    "camera/live/restore.py",
    "camera/live/transport.py",
)

DEFAULT_LOCK_DIR = Path(os.path.expanduser("~/.cache/camoufox-live"))


def default_lock_path(port: int, lock_dir: Optional[Path] = None) -> Path:
    base = lock_dir if lock_dir is not None else DEFAULT_LOCK_DIR
    return base / f"daemon-{int(port)}.lock"


def iso_now_local() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


@dataclass(frozen=True)
class FileDigest:
    relpath: str
    sha256: str
    mtime_ns: int
    size: int
    exists: bool


@dataclass(frozen=True)
class CodeFingerprintSnapshot:
    fingerprint: str
    files: dict[str, FileDigest]
    computed_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "codeFingerprint": self.fingerprint,
            "computedAt": self.computed_at,
            "files": {
                rel: {
                    "sha256": fd.sha256,
                    "mtimeNs": fd.mtime_ns,
                    "size": fd.size,
                    "exists": fd.exists,
                }
                for rel, fd in self.files.items()
            },
        }


def _hash_single_file(path: Path) -> tuple[str, int, int, bool]:
    try:
        st = path.stat()
    except OSError:
        return "MISSING", 0, 0, False
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        return "UNREADABLE", int(st.st_mtime_ns), int(st.st_size), False
    return h.hexdigest(), int(st.st_mtime_ns), int(st.st_size), True


def compute_code_fingerprint(
    repo_root: Path,
    watched_files: tuple[str, ...] = WATCHED_RUNTIME_FILES,
) -> CodeFingerprintSnapshot:
    """Compute deterministic aggregate sha256 over the watched live runtime files."""
    root = Path(repo_root).resolve()
    files: dict[str, FileDigest] = {}
    agg = hashlib.sha256()
    for rel in sorted(watched_files):
        full = root / rel
        digest, mtime_ns, size, exists = _hash_single_file(full)
        files[rel] = FileDigest(
            relpath=rel,
            sha256=digest,
            mtime_ns=mtime_ns,
            size=size,
            exists=exists,
        )
        agg.update(f"{rel}\0{digest}\n".encode("utf-8"))
    return CodeFingerprintSnapshot(
        fingerprint=agg.hexdigest(),
        files=files,
        computed_at=iso_now_local(),
    )


class CodeFingerprintWatcher:
    """Low-frequency off-path watcher: stat mtime every poll_interval_s, rehash sha256 on change."""

    def __init__(
        self,
        repo_root: Path,
        *,
        boot_snapshot: Optional[CodeFingerprintSnapshot] = None,
        watched_files: tuple[str, ...] = WATCHED_RUNTIME_FILES,
        poll_interval_s: float = 1.0,
        on_change: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.watched_files = tuple(sorted(watched_files))
        self.poll_interval_s = max(0.2, float(poll_interval_s))
        self._on_change = on_change
        self.boot_snapshot = boot_snapshot or compute_code_fingerprint(
            self.repo_root, self.watched_files
        )
        self._lock = threading.Lock()
        self._disk_snapshot: CodeFingerprintSnapshot = self.boot_snapshot
        self._last_stat: dict[str, tuple[int, int, bool]] = {
            rel: (fd.mtime_ns, fd.size, fd.exists)
            for rel, fd in self.boot_snapshot.files.items()
        }
        self._changed_files: list[str] = []
        self._change_reason: str = "none"
        self._last_notified_sig: Optional[tuple[str, tuple[str, ...], tuple[int, ...]]] = None
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop, name="code-fp-watch", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _stat_current(self) -> dict[str, tuple[int, int, bool]]:
        cur: dict[str, tuple[int, int, bool]] = {}
        for rel in self.watched_files:
            full = self.repo_root / rel
            try:
                st = full.stat()
                cur[rel] = (int(st.st_mtime_ns), int(st.st_size), True)
            except OSError:
                cur[rel] = (0, 0, False)
        return cur

    def check_now(self, force_rehash: bool = False) -> dict[str, Any]:
        """Fast mtime/size check; recomputes sha256 only when mtime/size/existence changed."""
        cur_stat = self._stat_current()
        with self._lock:
            stat_changed = force_rehash or (cur_stat != self._last_stat)

        if stat_changed:
            disk_snap = compute_code_fingerprint(self.repo_root, self.watched_files)
            changed_content: list[str] = []
            changed_mtime: list[str] = []
            for rel in self.watched_files:
                boot_fd = self.boot_snapshot.files[rel]
                disk_fd = disk_snap.files[rel]
                if disk_fd.sha256 != boot_fd.sha256 or disk_fd.exists != boot_fd.exists:
                    changed_content.append(rel)
                elif disk_fd.mtime_ns != boot_fd.mtime_ns or disk_fd.size != boot_fd.size:
                    changed_mtime.append(rel)
            changed_all = sorted(set(changed_content) | set(changed_mtime))
            if changed_content:
                reason = "content"
            elif changed_mtime:
                reason = "mtime"
            else:
                reason = "none"

            notify_payload: Optional[dict[str, Any]] = None
            with self._lock:
                self._last_stat = cur_stat
                self._disk_snapshot = disk_snap
                self._changed_files = changed_all
                self._change_reason = reason
                if changed_all:
                    sig = (
                        disk_snap.fingerprint,
                        tuple(changed_all),
                        tuple(disk_snap.files[r].mtime_ns for r in changed_all),
                    )
                    if sig != self._last_notified_sig:
                        self._last_notified_sig = sig
                        notify_payload = self._build_status_locked()
            if notify_payload is not None and self._on_change is not None:
                try:
                    self._on_change(notify_payload)
                except Exception:
                    pass

        with self._lock:
            return self._build_status_locked()

    def _build_status_locked(self) -> dict[str, Any]:
        matches = (
            self._disk_snapshot.fingerprint == self.boot_snapshot.fingerprint
            and len(self._changed_files) == 0
        )
        return {
            "bootCodeFingerprint": self.boot_snapshot.fingerprint,
            "diskCodeFingerprint": self._disk_snapshot.fingerprint,
            "codeMatchesDisk": matches,
            "changedFiles": list(self._changed_files),
            "codeChangeReason": self._change_reason,
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return self._build_status_locked()

    def _loop(self) -> None:
        while not self._stop_event.wait(self.poll_interval_s):
            try:
                self.check_now(force_rehash=False)
            except Exception:
                pass


class InstanceAlreadyRunningError(RuntimeError):
    """Raised when another daemon instance holds the flock lockfile."""

    def __init__(self, lock_path: Path, existing: dict[str, Any]) -> None:
        self.lock_path = lock_path
        self.existing = existing
        pid = existing.get("pid", "unknown")
        started = existing.get("startedAt", "unknown")
        fp = existing.get("codeFingerprint", "unknown")
        super().__init__(
            f"已有 daemon 实例正在运行 (lock={lock_path}, pid={pid}, "
            f"startedAt={started}, codeFingerprint={fp}); 如需接管请传 --replace"
        )


def _read_lock_metadata_fd(fd: int) -> dict[str, Any]:
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, 65536).decode("utf-8", errors="replace").strip()
        if not raw:
            return {}
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def read_lockfile_info(lock_path: Path) -> dict[str, Any]:
    """Read lockfile metadata and probe (non-blocking) whether an active process holds the flock."""
    info: dict[str, Any] = {
        "lockFile": str(lock_path),
        "exists": lock_path.exists(),
        "locked": False,
        "metadata": {},
    }
    if not lock_path.exists():
        return info
    fd = -1
    try:
        fd = os.open(str(lock_path), os.O_RDONLY)
        info["metadata"] = _read_lock_metadata_fd(fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Acquired lock immediately => no active holder
            fcntl.flock(fd, fcntl.LOCK_UN)
            info["locked"] = False
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                info["locked"] = True
            else:
                info["locked"] = False
    except OSError:
        pass
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    return info


def _pid_alive(pid: int) -> bool:
    if pid <= 1 or pid == os.getpid():
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _terminate_pid(pid: int, wait_s: float = 5.0) -> bool:
    """Send SIGTERM and wait up to wait_s; escalate to SIGKILL if still alive."""
    if not _pid_alive(pid):
        return True
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False

    deadline = time.monotonic() + max(0.5, float(wait_s))
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.05)

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False

    kill_deadline = time.monotonic() + 2.0
    while time.monotonic() < kill_deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.05)
    return not _pid_alive(pid)


def query_http_health(host: str, port: int, timeout_s: float = 2.0) -> Optional[dict[str, Any]]:
    url = f"http://{host}:{int(port)}/health"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8"))
            return data if isinstance(data, dict) else None
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _is_port_bound(host: str, port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(0.3)
        return sock.connect_ex((host, int(port))) == 0
    finally:
        try:
            sock.close()
        except OSError:
            pass


class SingleInstanceLock:
    """Advisory flock(LOCK_EX|LOCK_NB) lock with JSON holder metadata and --replace takeover."""

    def __init__(
        self,
        lock_path: Path,
        *,
        host: str = "127.0.0.1",
        port: int = 18765,
    ) -> None:
        self.lock_path = Path(lock_path)
        self.host = host
        self.port = int(port)
        self._fd: Optional[int] = None
        self.metadata: dict[str, Any] = {}

    def acquire(
        self,
        *,
        code_fingerprint: str,
        started_at: str,
        started_at_epoch: float,
        replace: bool = False,
        replace_timeout_s: float = 6.0,
    ) -> dict[str, Any]:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o644)
        acquired = False
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    raise
                existing = _read_lock_metadata_fd(fd)
                if not existing:
                    health = query_http_health(self.host, self.port, timeout_s=1.0)
                    if health:
                        existing = {
                            "pid": health.get("pid"),
                            "startedAt": health.get("startedAt", "unknown"),
                            "codeFingerprint": health.get("bootCodeFingerprint", "unknown"),
                            "port": self.port,
                        }
                if not replace:
                    raise InstanceAlreadyRunningError(self.lock_path, existing)

                old_pid = existing.get("pid")
                if isinstance(old_pid, int) and old_pid > 1 and old_pid != os.getpid():
                    print(
                        f"[live-daemon] --replace: terminating existing daemon pid={old_pid} "
                        f"(startedAt={existing.get('startedAt')}, fp={existing.get('codeFingerprint')})",
                        flush=True,
                    )
                    _terminate_pid(old_pid, wait_s=replace_timeout_s)

                deadline = time.monotonic() + max(1.0, float(replace_timeout_s))
                while time.monotonic() < deadline:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        acquired = True
                        break
                    except OSError as retry_exc:
                        if retry_exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                            raise
                        time.sleep(0.05)

                if not acquired:
                    raise InstanceAlreadyRunningError(self.lock_path, _read_lock_metadata_fd(fd))

            # Handle legacy pre-lockfile daemon occupying the target HTTP port when --replace is passed
            if replace and _is_port_bound(self.host, self.port):
                health = query_http_health(self.host, self.port, timeout_s=1.0)
                legacy_pid = health.get("pid") if health else None
                if isinstance(legacy_pid, int) and legacy_pid > 1 and legacy_pid != os.getpid():
                    print(
                        f"[live-daemon] --replace: terminating legacy daemon pid={legacy_pid} on {self.host}:{self.port}",
                        flush=True,
                    )
                    _terminate_pid(legacy_pid, wait_s=replace_timeout_s)
                    port_deadline = time.monotonic() + 3.0
                    while time.monotonic() < port_deadline and _is_port_bound(self.host, self.port):
                        time.sleep(0.05)

            meta = {
                "pid": os.getpid(),
                "host": self.host,
                "port": self.port,
                "startedAt": started_at,
                "startedAtEpoch": round(float(started_at_epoch), 3),
                "codeFingerprint": code_fingerprint,
                "lockFile": str(self.lock_path),
            }
            payload = (json.dumps(meta, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.write(fd, payload)
            os.fsync(fd)
            self._fd = fd
            self.metadata = meta
            return meta
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def release(self) -> None:
        fd = self._fd
        self._fd = None
        if fd is None:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


def build_status_report(
    *,
    host: str,
    port: int,
    repo_root: Path,
    lock_path: Optional[Path] = None,
    timeout_s: float = 2.0,
) -> tuple[int, dict[str, Any]]:
    """Query running daemon via /health (with lockfile fallback) and compare with disk code."""
    lp = lock_path if lock_path is not None else default_lock_path(port)
    disk_snap = compute_code_fingerprint(repo_root)
    lock_info = read_lockfile_info(lp)
    health = query_http_health(host, port, timeout_s=timeout_s)

    if health is not None:
        boot_fp = health.get("bootCodeFingerprint")
        disk_fp_daemon = health.get("diskCodeFingerprint")
        matches_daemon = health.get("codeMatchesDisk")
        # Cross-check with live disk snapshot computed by CLI as well
        if boot_fp is None:
            code_matches = False
            changed_files = list(WATCHED_RUNTIME_FILES)
            warning = "运行中的 daemon 未上报 bootCodeFingerprint（疑似旧版进程），请重启"
        else:
            code_matches = bool(matches_daemon) and (boot_fp == disk_snap.fingerprint)
            changed_files = list(health.get("changedFiles") or [])
            if boot_fp != disk_snap.fingerprint and not changed_files:
                changed_files = ["<fingerprint-mismatch>"]
            warning = None if code_matches else "代码已变更，请重启"

        report: dict[str, Any] = {
            "ok": True,
            "running": True,
            "endpoint": f"http://{host}:{int(port)}/health",
            "pid": health.get("pid"),
            "startedAt": health.get("startedAt"),
            "uptimeSec": health.get("uptimeSec"),
            "bootCodeFingerprint": boot_fp,
            "diskCodeFingerprint": disk_snap.fingerprint,
            "daemonReportedDiskFingerprint": disk_fp_daemon,
            "codeMatchesDisk": code_matches,
            "changedFiles": changed_files,
            "measuredFps": health.get("measuredFps"),
            "e2eP50Ms": health.get("e2eP50Ms"),
            "e2eP95Ms": health.get("e2eP95Ms"),
            "stageMs": health.get("stageMs"),
            "interp": health.get("interp"),
            "restore": health.get("restore"),
            "features": health.get("features"),
            "lockFile": str(lp),
            "lockHeld": lock_info["locked"],
        }
        if warning:
            report["warning"] = warning
        return 0, report

    meta = lock_info.get("metadata") or {}
    report = {
        "ok": False,
        "running": False,
        "endpoint": f"http://{host}:{int(port)}/health",
        "pid": meta.get("pid") if lock_info["locked"] else None,
        "startedAt": meta.get("startedAt") if lock_info["locked"] else None,
        "bootCodeFingerprint": meta.get("codeFingerprint") if lock_info["locked"] else None,
        "diskCodeFingerprint": disk_snap.fingerprint,
        "codeMatchesDisk": False,
        "changedFiles": [],
        "stageMs": None,
        "lockFile": str(lp),
        "lockHeld": lock_info["locked"],
        "lastLockMetadata": meta,
        "message": (
            f"daemon HTTP 不可达（http://{host}:{int(port)}/health），"
            + ("但 lockfile 仍被占用（可能正在启动中）" if lock_info["locked"] else "未检测到运行中的实例")
        ),
    }
    return 1, report
