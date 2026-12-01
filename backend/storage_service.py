"""
OMNI-GUARD Private Artifact Storage Abstraction
Supports:
  - local: Development filesystem storage under backend/ (with path-traversal guards)
  - supabase: Private Supabase Storage bucket via authenticated service-role REST API

Never uses public buckets or public URLs for malware samples or quarantined artifacts.
"""

import os
from typing import Dict, Any
from urllib.parse import quote

import httpx

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
LOCAL_STORAGE_ROOTS = (
    os.path.abspath(os.path.join(BACKEND_DIR, "quarantine_samples")),
    os.path.abspath(os.path.join(BACKEND_DIR, "uploads")),
    os.path.abspath(os.path.join(BACKEND_DIR, "storage_vault")),
)


class StorageBackendError(RuntimeError):
    """Raised when persistent artifact storage fails."""


def get_storage_mode() -> str:
    return os.getenv("STORAGE_BACKEND", "local").strip().lower() or "local"


def _get_supabase_config() -> tuple[str, str, str]:
    url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
    key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    bucket = os.getenv("SUPABASE_STORAGE_BUCKET", "omni-guard-private").strip()
    if not url or not key or not bucket:
        raise StorageBackendError(
            "STORAGE_BACKEND=supabase requires SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, and SUPABASE_STORAGE_BUCKET."
        )
    return url, key, bucket


def _validate_object_key(object_key: str) -> str:
    cleaned = object_key.replace("\\", "/").lstrip("/")
    if not cleaned or ".." in cleaned.split("/"):
        raise StorageBackendError("Invalid storage object key.")
    return cleaned


def _resolve_safe_local_path(storage_ref: str) -> str:
    candidate = os.path.abspath(
        storage_ref if os.path.isabs(storage_ref) else os.path.join(BACKEND_DIR, storage_ref)
    )
    if not any(candidate == root or candidate.startswith(root + os.sep) for root in LOCAL_STORAGE_ROOTS):
        raise StorageBackendError("Access denied: storage path outside allowed vault roots.")
    return candidate


def put_bytes(object_key: str, data: bytes, content_type: str = "application/octet-stream", local_path: str = "") -> str:
    """
    Stores artifact bytes in the configured private storage backend.
    Raises StorageBackendError on failure (never silently succeeds).
    """
    clean_key = _validate_object_key(object_key)
    mode = get_storage_mode()

    if mode == "supabase":
        url, key, bucket = _get_supabase_config()
        encoded_key = quote(clean_key, safe="/")
        endpoint = f"{url}/storage/v1/object/{quote(bucket, safe='')}/{encoded_key}"
        headers = {
            "Authorization": f"Bearer {key}",
            "apikey": key,
            "Content-Type": content_type or "application/octet-stream",
            "x-upsert": "true",
        }
        try:
            with httpx.Client(timeout=30.0) as client:
                resp = client.post(endpoint, content=data, headers=headers)
            if resp.status_code not in (200, 201):
                raise StorageBackendError(f"Supabase private upload failed with HTTP {resp.status_code}.")
            return f"supabase://{bucket}/{clean_key}"
        except StorageBackendError:
            raise
        except Exception as exc:
            raise StorageBackendError(f"Supabase storage request failed: {exc}") from exc

    if mode != "local":
        raise StorageBackendError(f"Unsupported STORAGE_BACKEND '{mode}'. Expected 'local' or 'supabase'.")

    target = _resolve_safe_local_path(local_path or os.path.join("storage_vault", clean_key))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "wb") as fh:
        fh.write(data)
    return local_path or target


def get_bytes(storage_ref: str) -> bytes:
    """Retrieves artifact bytes from private Supabase Storage or local vault."""
    if not storage_ref:
        raise StorageBackendError("Missing storage reference.")

    if storage_ref.startswith("supabase://"):
        url, key, default_bucket = _get_supabase_config()
        rest = storage_ref[len("supabase://"):]
        parts = rest.split("/", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise StorageBackendError("Malformed Supabase storage URI.")
        bucket, obj_key = parts[0], _validate_object_key(parts[1])
        encoded_key = quote(obj_key, safe="/")
        endpoint = f"{url}/storage/v1/object/authenticated/{quote(bucket or default_bucket, safe='')}/{encoded_key}"
        headers = {
            "Authorization": f"Bearer {key}",
            "apikey": key,
        }
        try:
            with httpx.Client(timeout=30.0) as client:
                resp = client.get(endpoint, headers=headers)
            if resp.status_code != 200:
                raise StorageBackendError(f"Supabase private download failed with HTTP {resp.status_code}.")
            return resp.content
        except StorageBackendError:
            raise
        except Exception as exc:
            raise StorageBackendError(f"Supabase download failed: {exc}") from exc

    local_target = _resolve_safe_local_path(storage_ref)
    if not os.path.isfile(local_target):
        raise StorageBackendError("Artifact file not found in local storage.")
    with open(local_target, "rb") as fh:
        return fh.read()


def delete_object(storage_ref: str) -> bool:
    """Deletes an artifact from private Supabase Storage or local vault."""
    if not storage_ref:
        return False

    if storage_ref.startswith("supabase://"):
        url, key, default_bucket = _get_supabase_config()
        rest = storage_ref[len("supabase://"):]
        parts = rest.split("/", 1)
        if len(parts) != 2:
            return False
        bucket, obj_key = parts[0], _validate_object_key(parts[1])
        encoded_key = quote(obj_key, safe="/")
        endpoint = f"{url}/storage/v1/object/{quote(bucket or default_bucket, safe='')}/{encoded_key}"
        headers = {"Authorization": f"Bearer {key}", "apikey": key}
        with httpx.Client(timeout=20.0) as client:
            resp = client.delete(endpoint, headers=headers)
        return resp.status_code in (200, 204)

    local_target = _resolve_safe_local_path(storage_ref)
    if os.path.isfile(local_target):
        os.remove(local_target)
        return True
    return False


def get_storage_health() -> Dict[str, Any]:
    mode = get_storage_mode()
    if mode == "supabase":
        configured = bool(
            os.getenv("SUPABASE_URL", "").strip()
            and os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
            and os.getenv("SUPABASE_STORAGE_BUCKET", "omni-guard-private").strip()
        )
        return {"backend": "supabase_private", "configured": configured, "persistent": True}
    return {"backend": "local_filesystem", "configured": True, "persistent": False}
