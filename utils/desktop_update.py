"""Platform handoff, isolated staging and restart for packaged desktop updates."""

import ctypes
import os
import posixpath
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath

from constants import APP_DATA_DIR, APP_NAME
from password_safe.updates import UpdateError
from utils.vault_file_lock import FileLockBusy, vault_file_lock

MAX_EXPANDED_BYTES = 2 * 1024**3
MAX_MEMBERS = 50_000
UPDATE_ARGUMENT = "--apply-release-update"
DATA_NAMES = {"vault.pm2", "vault.pm2.bak", "records.json", "settings.json", "backups"}
WAIT_SECONDS = 60
READY_ENV = "PASSWORD_SAFE_UPDATE_READY"


def launch_environment() -> dict[str, str]:
    env = os.environ.copy()
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    if sys.platform == "linux":
        original = env.pop("LD_LIBRARY_PATH_ORIG", None)
        if original is None:
            env.pop("LD_LIBRARY_PATH", None)
        else:
            env["LD_LIBRARY_PATH"] = original
    return env


def validate_target(target: Path) -> None:
    data = APP_DATA_DIR.resolve()
    if (
        target == data or target in data.parents or data in target.parents
        or target.parent == target or any((target / name).exists() for name in DATA_NAMES)
        or not (target / "_internal").is_dir()
    ):
        raise UpdateError("Для автообновления нужна отдельная папка приложения без пользовательских данных.")


def executable_revision(executable: Path) -> str:
    info = executable.stat()
    return f"{info.st_dev}:{info.st_ino}:{info.st_mtime_ns}:{info.st_size}"


def wait_for_parent(pid: int) -> None:
    if pid <= 0 or pid == os.getpid():
        raise UpdateError("Некорректный процесс обновления.")
    if sys.platform == "linux":
        from select import poll

        try:
            descriptor = os.pidfd_open(pid)
        except ProcessLookupError:
            return
        try:
            events = poll()
            events.register(descriptor)
            if events.poll(WAIT_SECONDS * 1000):
                return
        finally:
            os.close(descriptor)
    else:
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.WaitForSingleObject.restype = wintypes.DWORD
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not handle:
            if ctypes.get_last_error() == 87:  # ERROR_INVALID_PARAMETER: process already exited
                return
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if kernel.WaitForSingleObject(handle, WAIT_SECONDS * 1000) == 0:
                return
        finally:
            kernel.CloseHandle(handle)
    raise UpdateError("Приложение не завершилось вовремя. Обновление отменено.")


def extract_linux_release(artifact: Path, staging: Path) -> Path:
    total_bytes = 0
    with tarfile.open(artifact, "r:gz") as archive:
        for index, member in enumerate(archive, start=1):
            parts = PurePosixPath(member.name).parts
            if (
                index > MAX_MEMBERS or not parts or parts[0] != APP_NAME
                or ".." in parts or not (member.isfile() or member.isdir() or member.issym())
                or member.size < 0
            ):
                raise UpdateError("Архив содержит недопустимый элемент.")
            if member.issym():
                # PyInstaller ships relative symlinks inside its private library directory.
                link = PurePosixPath(member.linkname)
                resolved = posixpath.normpath(posixpath.join(*parts[:-1], member.linkname))
                if link.is_absolute() or not resolved.startswith(f"{APP_NAME}/_internal/"):
                    raise UpdateError("Недопустимая ссылка в архиве обновления.")
            total_bytes += member.size
            if total_bytes > MAX_EXPANDED_BYTES:
                raise UpdateError("Слишком большой распакованный архив обновления.")
            archive.extract(member, staging, filter="data")
    prepared = staging / APP_NAME
    executable = prepared / APP_NAME
    if not stat.S_ISREG(executable.lstat().st_mode) or not os.access(executable, os.X_OK):
        raise UpdateError("В архиве отсутствует исполняемый файл passwordSafe.")
    validate_target(prepared)
    return prepared


def exchange_directories(first: Path, second: Path) -> None:
    # Linux RENAME_EXCHANGE keeps the installation path valid across a crash.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(first), -100, os.fsencode(second), 2) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def restart(executable: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="passwordSafe-startup-") as directory:
        ready = Path(directory) / "ready"
        env = launch_environment()
        env[READY_ENV] = str(ready)
        process = subprocess.Popen([str(executable)], cwd=executable.parent, env=env)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if ready.is_file():
                return
            if process.poll() is not None:
                break
            time.sleep(0.1)
        if process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired as exc:
                raise UpdateError("Не удалось остановить новую версию для отката.") from exc
        raise UpdateError("Новая версия не смогла открыть окно приложения.")


class DesktopUpdateInstaller:
    def __init__(self, executable: Path):
        self._executable = executable.resolve()

    def schedule(self, artifact: Path) -> None:
        executable = self._executable
        target = executable.parent
        validate_target(target)
        revision = executable_revision(executable)
        pid = str(os.getpid())
        if os.name == "nt":
            staging = Path(tempfile.mkdtemp(prefix="passwordSafe-installer-"))
        else:
            staging = Path(tempfile.mkdtemp(prefix=".passwordSafe-update-", dir=target.parent))
        try:
            if os.name == "nt":
                installer = staging / f"{APP_NAME}-Setup.exe"
                shutil.copyfile(artifact, installer)
                command = [str(installer), UPDATE_ARGUMENT, pid, str(target), revision]
            else:
                extract_linux_release(artifact, staging)
                command = [str(executable), UPDATE_ARGUMENT, pid, str(staging), revision]
            subprocess.Popen(command, cwd=staging, env=launch_environment())
        except (OSError, tarfile.TarError, UpdateError):
            shutil.rmtree(staging, ignore_errors=True)
            raise


def apply_linux_update(executable: Path, pid: int, staging: Path, revision: str) -> None:
    target = executable.resolve().parent
    staging = staging.resolve()
    if staging.parent != target.parent or not staging.name.startswith(".passwordSafe-update-"):
        raise UpdateError("Некорректная папка подготовки обновления.")
    prepared = staging / APP_NAME
    preserve_previous = False
    try:
        wait_for_parent(pid)
        with vault_file_lock(target.parent / f".{target.name}-updater"):
            validate_target(target)
            validate_target(prepared)
            if executable_revision(executable) != revision:
                raise UpdateError("Приложение уже изменилось. Повторите проверку обновлений.")
            os.chdir(target.parent)
            exchange_directories(target, prepared)
            preserve_previous = True
            try:
                restart(executable)
            except (OSError, UpdateError) as exc:
                try:
                    exchange_directories(target, prepared)
                except OSError:
                    raise UpdateError(f"Предыдущая версия сохранена в {prepared}.") from exc
                preserve_previous = False
                raise UpdateError("Новая версия не запустилась. Восстановлена предыдущая версия.") from exc
    except FileLockBusy:
        raise UpdateError("Обновление уже выполняется.") from None
    finally:
        if not preserve_previous:
            shutil.rmtree(staging, ignore_errors=True)
