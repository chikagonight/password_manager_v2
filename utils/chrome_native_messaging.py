"""Per-user Google Chrome Native Messaging registration on Linux."""

import fcntl
import json
import os
import stat
from hashlib import sha256
from pathlib import Path

from password_safe.ports import PegboardRegistrationPlan, ValidationError
from utils.atomic_file import atomic_write

HOST_NAME = "io.github.chikagonight.pegboard_passwordsafe"
MANIFEST_DIR = "NativeMessagingHosts"


def default_chrome_data() -> Path:
    config = os.environ.get("CHROME_CONFIG_HOME") or os.environ.get("XDG_CONFIG_HOME")
    return (Path(config) if config else Path.home() / ".config") / "google-chrome"


def _read_manifest(path: Path) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("Native Messaging manifest is not a regular file")
        data = stream.read(64 * 1024 + 1)
    if len(data) > 64 * 1024:
        raise OSError("Native Messaging manifest is too large")
    return data


def _parse_manifest(data: bytes | None) -> dict:
    if data is not None:
        try:
            manifest = json.loads(data)
            if isinstance(manifest, dict):
                return manifest
        except (ValueError, RecursionError):
            pass
    return {}


class ChromeNativeMessagingRegistry:
    def __init__(self, executable: Path):
        self._executable = executable.resolve()

    def inspect(self, chrome_data: Path, extension_id: str) -> PegboardRegistrationPlan:
        path = (chrome_data / MANIFEST_DIR).resolve() / f"{HOST_NAME}.json"
        data = _read_manifest(path)
        existing = _parse_manifest(data)
        executable = str(self._executable)
        origin = f"chrome-extension://{extension_id}/"
        current = None
        if data is not None:
            current_path = existing.get("path")
            origins = existing.get("allowed_origins")
            current = (
                current_path if isinstance(current_path, str) else "не указан",
                ", ".join(origins) if isinstance(origins, list) and origins
                and all(isinstance(item, str) for item in origins) else "не указаны",
            )
        return PegboardRegistrationPlan(
            manifest=path,
            revision=sha256(data).digest() if data is not None else None,
            current=current,
            desired=(executable, origin),
            matches=(
                existing.get("name") == HOST_NAME
                and existing.get("type") == "stdio"
                and existing.get("path") == executable
                and existing.get("allowed_origins") == [origin]
            ),
        )

    def write(self, plan: PegboardRegistrationPlan) -> None:
        if not self._executable.is_file() or not os.access(self._executable, os.X_OK):
            raise ValidationError("Исполняемый хост Pegboard недоступен. Проверьте установку passwordSafe.")
        executable, origin = plan.desired
        manifest = {
            "name": HOST_NAME,
            "description": "Локальный хост Pegboard для passwordSafe",
            "path": executable,
            "type": "stdio",
            "allowed_origins": [origin],
        }
        data = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode()
        plan.manifest.parent.mkdir(parents=True, exist_ok=True)
        directory = os.open(plan.manifest.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            previous = _read_manifest(plan.manifest)
            revision = sha256(previous).digest() if previous is not None else None
            if revision != plan.revision:
                raise ValidationError("Регистрация изменилась. Проверьте её и попробуйте ещё раз.")
            atomic_write(plan.manifest, data)
        finally:
            os.close(directory)
