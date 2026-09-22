import os
from typing import Callable, Any
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class DownloadWatcher(FileSystemEventHandler):
    def __init__(self, callback: Callable[[str], None]):
        super().__init__()
        self.callback = callback

    def on_created(self, event: Any) -> None:
        if not event.is_directory:
            file_path = str(event.src_path)
            print(f"[*] Detected created file: {file_path}")
            self.callback(file_path)

    def on_moved(self, event: Any) -> None:
        if not event.is_directory:
            file_path = str(event.dest_path)
            print(f"[*] Detected renamed/moved file: {file_path}")
            self.callback(file_path)

def start_file_monitor(watch_path: str, callback: Callable[[str], None]):
    expanded_path = os.path.expandvars(watch_path)
    if not os.path.exists(expanded_path):
        os.makedirs(expanded_path, exist_ok=True)

    event_handler = DownloadWatcher(callback)
    observer = Observer()
    observer.schedule(event_handler, path=expanded_path, recursive=False)
    observer.start()
    return observer