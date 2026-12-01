"""
OMNI-GUARD Windows Folder Monitor
Watches explicitly configured user directories recursively using watchdog (ReadDirectoryChangesW on Windows)
with debouncing, deduplication, rename/move detection, permission-error resilience,
unavailable-folder recovery, rapid-change burst detection, and file-stability checks.
"""

import os
import stat
import time
import queue
import threading
from collections import deque
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

DEFAULT_TEMP_EXTENSIONS: Set[str] = {
    ".tmp",
    ".crdownload",
    ".part",
    ".opdownload",
    ".download",
    ".partial",
    ".swp",
}

DEFAULT_EXCLUDED_DIRS: Set[str] = {
    "node_modules",
    ".git",
    "__pycache__",
    ".venv",
    "venv",
}


def is_reparse_or_symlink(path: str) -> bool:
    """Returns True if path is a symlink or Windows reparse point (junction)."""
    try:
        if os.path.islink(path):
            return True
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        return bool(attrs & reparse_flag)
    except OSError:
        return False


def is_excluded_path(path: str, exclusions: Iterable[str]) -> bool:
    """Checks whether a file path matches temporary extensions or excluded directories."""
    name = os.path.basename(path).lower()
    if not name or name.startswith("~$") or name in ("desktop.ini", "thumbs.db"):
        return True
    _, ext = os.path.splitext(name)
    if ext in DEFAULT_TEMP_EXTENSIONS:
        return True

    norm_parts = {p.lower() for p in os.path.normpath(path).split(os.sep) if p}
    if norm_parts & DEFAULT_EXCLUDED_DIRS:
        return True

    for excl in exclusions:
        e = excl.strip().lower()
        if not e:
            continue
        if e.startswith(".") and ext == e:
            return True
        if e in norm_parts or name == e:
            return True
    return False


def wait_for_file_stability(
    file_path: str,
    timeout_seconds: float = 30.0,
    poll_interval: float = 0.5,
) -> bool:
    """
    Waits until a file stops growing and can be opened for reading without a sharing lock.
    Returns False if the file vanished, is a symlink, or remained locked past timeout.
    """
    deadline = time.monotonic() + timeout_seconds
    last_size = -1
    last_mtime = -1.0
    stable_ticks = 0

    while time.monotonic() < deadline:
        if not os.path.exists(file_path) or not os.path.isfile(file_path):
            return False
        if is_reparse_or_symlink(file_path):
            return False
        try:
            st = os.stat(file_path)
            if st.st_size == last_size and st.st_mtime == last_mtime:
                with open(file_path, "rb") as fh:
                    fh.read(1)
                stable_ticks += 1
                if stable_ticks >= 2:
                    return True
            else:
                last_size = st.st_size
                last_mtime = st.st_mtime
                stable_ticks = 0
        except (PermissionError, OSError):
            stable_ticks = 0
        time.sleep(poll_interval)

    return False


class _DebouncedEventHandler(FileSystemEventHandler):
    def __init__(
        self,
        event_queue: queue.Queue,
        exclusions: List[str],
        debounce_seconds: float = 1.5,
        paused_flag: Optional[Callable[[], bool]] = None,
        burst_threshold: int = 15,
        burst_window_seconds: float = 10.0,
    ):
        super().__init__()
        self.event_queue = event_queue
        self.exclusions = exclusions
        self.debounce_seconds = debounce_seconds
        self.paused_flag = paused_flag
        self.burst_threshold = burst_threshold
        self.burst_window_seconds = burst_window_seconds
        self._recent: Dict[Tuple[str, str], float] = {}
        self._burst_times: Deque[float] = deque()
        self._last_burst_alert = 0.0
        self._lock = threading.Lock()

    def _enqueue(self, event_type: str, raw_path: str) -> None:
        if self.paused_flag and self.paused_flag():
            return
        if not raw_path:
            return
        norm_path = os.path.abspath(raw_path)
        if event_type != "file_deleted" and is_reparse_or_symlink(norm_path):
            return
        if is_excluded_path(norm_path, self.exclusions):
            return

        now = time.monotonic()
        burst_triggered = False
        key = (event_type, norm_path)
        with self._lock:
            last = self._recent.get(key, 0.0)
            if now - last < self.debounce_seconds:
                return
            # Coalesce file_modified immediately following file_created/file_moved/file_renamed on the same path
            if event_type == "file_modified":
                created_at = max(
                    self._recent.get(("file_created", norm_path), 0.0),
                    self._recent.get(("file_moved", norm_path), 0.0),
                    self._recent.get(("file_renamed", norm_path), 0.0),
                )
                if now - created_at < max(3.0, self.debounce_seconds * 2):
                    return
            self._recent[key] = now
            if len(self._recent) > 1000:
                cutoff = now - (self.debounce_seconds * 5)
                self._recent = {k: v for k, v in self._recent.items() if v >= cutoff}

            self._burst_times.append(now)
            while self._burst_times and (now - self._burst_times[0]) > self.burst_window_seconds:
                self._burst_times.popleft()
            if (
                len(self._burst_times) >= self.burst_threshold
                and (now - self._last_burst_alert) >= self.burst_window_seconds
            ):
                self._last_burst_alert = now
                burst_triggered = True

        try:
            self.event_queue.put_nowait((event_type, norm_path))
            if burst_triggered:
                self.event_queue.put_nowait(("suspicious_burst", norm_path))
        except queue.Full:
            pass

    def on_created(self, event):
        if not event.is_directory:
            self._enqueue("file_created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._enqueue("file_modified", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._enqueue("file_deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            src_dir = os.path.dirname(os.path.abspath(event.src_path))
            dst_dir = os.path.dirname(os.path.abspath(event.dest_path))
            ev_name = "file_renamed" if os.path.normcase(src_dir) == os.path.normcase(dst_dir) else "file_moved"
            self._enqueue(ev_name, event.dest_path)


class FolderMonitor:
    """Manages deduplicated recursive watchdog observers with automatic folder recovery."""

    def __init__(
        self,
        folders: List[str],
        exclusions: Optional[List[str]] = None,
        max_queue_size: int = 400,
        debounce_seconds: float = 1.5,
        paused_flag: Optional[Callable[[], bool]] = None,
    ):
        self.folders = self._dedupe_folders(folders)
        self.exclusions = list(exclusions or [])
        self.debounce_seconds = debounce_seconds
        self.paused_flag = paused_flag
        self.event_queue: queue.Queue = queue.Queue(maxsize=max_queue_size)
        self.handler = _DebouncedEventHandler(
            event_queue=self.event_queue,
            exclusions=self.exclusions,
            debounce_seconds=debounce_seconds,
            paused_flag=paused_flag,
        )
        self.observer = Observer()
        self._watches: Dict[str, Any] = {}
        self.active_folders: List[str] = []
        self.skipped_folders: Dict[str, str] = {}

    @staticmethod
    def _dedupe_folders(folders: Iterable[str]) -> List[str]:
        seen: Set[str] = set()
        result: List[str] = []
        for raw in folders:
            if not raw:
                continue
            abs_p = os.path.abspath(os.path.expanduser(str(raw).strip()))
            norm_key = os.path.normcase(os.path.realpath(abs_p))
            if norm_key not in seen:
                seen.add(norm_key)
                result.append(abs_p)
        return result

    def _sync_watches(self) -> List[str]:
        new_active: List[str] = []
        new_skipped: Dict[str, str] = {}
        for folder in self.folders:
            if not os.path.isdir(folder):
                if folder in self._watches:
                    try:
                        self.observer.unschedule(self._watches.pop(folder))
                    except Exception:
                        self._watches.pop(folder, None)
                new_skipped[folder] = "Directory does not exist"
                continue
            if is_reparse_or_symlink(folder):
                new_skipped[folder] = "Skipped symlink or reparse point"
                continue
            if not os.access(folder, os.R_OK):
                new_skipped[folder] = "Permission denied"
                continue
            if folder in self._watches:
                new_active.append(folder)
                continue
            try:
                watch = self.observer.schedule(self.handler, folder, recursive=True)
                self._watches[folder] = watch
                new_active.append(folder)
            except Exception as exc:
                new_skipped[folder] = f"Watcher error: {exc}"
        self.active_folders = new_active
        self.skipped_folders = new_skipped
        return self.active_folders

    def start(self) -> List[str]:
        self._sync_watches()
        if not self.observer.is_alive():
            self.observer.start()
        return self.active_folders

    def refresh_watchers(self) -> List[str]:
        """Re-checks unavailable folders and recovers watchers if observer stopped or folders return."""
        if not self.observer.is_alive():
            self._watches = {}
            self.observer = Observer()
            self._sync_watches()
            try:
                self.observer.start()
            except Exception:
                pass
            return self.active_folders
        return self._sync_watches()

    def get_monitoring_state(self) -> str:
        if self.paused_flag and self.paused_flag():
            return "Stopped"
        if not self.observer.is_alive():
            return "Stopped"
        total = len(self.folders)
        active = len(self.active_folders)
        if total == 0 or active == 0:
            return "Error"
        if active < total:
            return "Partially Active"
        return "Active"

    def reconfigure(self, folders: List[str], exclusions: Optional[List[str]] = None) -> List[str]:
        """Safely restarts observers if monitored folders or exclusions changed."""
        new_folders = self._dedupe_folders(folders)
        new_exclusions = list(exclusions or [])
        if new_folders == self.folders and new_exclusions == self.exclusions:
            return self.refresh_watchers()
        self.stop()
        self.folders = new_folders
        self.exclusions = new_exclusions
        self._watches = {}
        self.handler = _DebouncedEventHandler(
            event_queue=self.event_queue,
            exclusions=self.exclusions,
            debounce_seconds=self.debounce_seconds,
            paused_flag=self.paused_flag,
        )
        self.observer = Observer()
        return self.start()

    def stop(self) -> None:
        self._watches = {}
        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join(timeout=5.0)
