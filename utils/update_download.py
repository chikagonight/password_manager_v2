"""Download release assets from the configured repository and verify their GitHub SHA-256 digest."""

import hashlib
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.client import HTTPException
from pathlib import Path
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from password_safe.ports import ProgressCallback
from password_safe.updates import UpdateError
from utils.github_releases import RELEASES_URL

MAX_ASSET_BYTES = 512 * 1024**2
ASSET_HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}


class ReleaseRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != "https" or url.netloc not in ASSET_HOSTS:
            raise UpdateError("GitHub перенаправил загрузку на неожиданный адрес.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class GitHubUpdateDownload:
    def __init__(self, asset_name: str | Callable[[str], str]):
        self._asset_name = asset_name
        self._opener = build_opener(ReleaseRedirects())

    @contextmanager
    def workspace(self) -> Iterator[Path]:
        with tempfile.TemporaryDirectory(prefix="passwordSafe-download-") as directory:
            yield Path(directory)

    def download(self, tag: str, sha256: str, destination: Path, progress: ProgressCallback) -> None:
        asset_name = self._asset_name(tag) if callable(self._asset_name) else self._asset_name
        url = f"{RELEASES_URL}/download/{quote(tag, safe='')}/{quote(asset_name, safe='')}"
        digest = hashlib.sha256()
        try:
            with self._open(url) as response, destination.open("xb") as file:
                total = int(response.headers.get("Content-Length", "0"))
                if not 0 <= total <= MAX_ASSET_BYTES:
                    raise UpdateError("Недопустимый размер обновления.")
                downloaded = 0
                progress(0, total, "Загрузка обновления")
                while chunk := response.read(256 * 1024):
                    downloaded += len(chunk)
                    if downloaded > MAX_ASSET_BYTES or (total and downloaded > total):
                        raise UpdateError("Недопустимый размер обновления.")
                    file.write(chunk)
                    digest.update(chunk)
                    progress(downloaded, total, "Загрузка обновления")
                if not downloaded or (total and total != downloaded):
                    raise UpdateError("Загрузка обновления прервалась.")
            if digest.hexdigest() != sha256:
                raise UpdateError("Контрольная сумма SHA-256 не совпадает. Установка отменена.")
        except (OSError, HTTPException, ValueError):
            raise UpdateError("Не удалось скачать обновление. Попробуйте ещё раз.") from None

    def _open(self, url: str):
        return self._opener.open(Request(url, headers={"User-Agent": "passwordSafe"}), timeout=15)
