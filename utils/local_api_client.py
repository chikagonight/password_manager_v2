"""Reference client for the loopback API. The CLI reports retrieval without printing passwords."""

import argparse
import getpass
import http.client
import json
import re
import ssl
import warnings

from password_safe.application import MAX_VAULT_PAGE_SIZE
from utils.local_api import (
    API_HOST,
    API_PORT,
    MAX_RESPONSE_BYTES,
    PASSWORD_PATH,
    RECORDS_PATH,
    VAULT_RECORDS_PATH,
    configure_tls,
)


def read_records(
    pairing_key: str, site: str | None, record_id: str | None = None, *, port: int = API_PORT,
) -> tuple[int, dict[str, object]]:
    body = {"site": site} if site is not None else {}
    if record_id is None:
        return _request(pairing_key, RECORDS_PATH, body, port)
    return _request(pairing_key, PASSWORD_PATH, {**body, "id": record_id}, port)


def read_vault_records(
    pairing_key: str, *, offset: int = 0, limit: int = MAX_VAULT_PAGE_SIZE,
    include_passwords: bool = False, port: int = API_PORT,
) -> tuple[int, dict[str, object]]:
    body = {"offset": offset, "limit": limit, "include_passwords": include_passwords}
    return _request(pairing_key, VAULT_RECORDS_PATH, body, port)


def _request(
    pairing_key: str, path: str, body: dict[str, object], port: int,
) -> tuple[int, dict[str, object]]:
    if not re.fullmatch(r"[a-f0-9]{32}\.[a-f0-9]{64}", pairing_key):
        raise ValueError("Некорректный формат ключа")
    client_id, key = pairing_key.split(".")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    configure_tls(context)
    # TLS authenticates the peer by possession of the PSK. This context offers no certificate-based ciphers.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    secret = bytes.fromhex(key)
    context.set_psk_client_callback(lambda _hint: (client_id, secret))
    connection = http.client.HTTPSConnection(API_HOST, port, context=context, timeout=5)
    try:
        # Windows can report a rejected PSK handshake as WSAECONNRESET.
        # Keep resets after connection establishment as transport errors.
        try:
            connection.connect()
        except ConnectionResetError as exc:
            raise ssl.SSLError("Соединение сброшено при установке TLS") from exc
        connection.request("POST", path, json.dumps(body), {"Content-Type": "application/json"})
        response = connection.getresponse()
        payload = response.read(MAX_RESPONSE_BYTES + 1)
        if len(payload) > MAX_RESPONSE_BYTES:
            raise ValueError("Слишком большой ответ API")
        return response.status, json.loads(payload)
    finally:
        connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Проверка чтения через локальный API passwordSafe")
    parser.add_argument("site", help="Адрес сайта для поиска")
    parser.add_argument("--record-id", help="Проверить получение пароля указанной записи")
    args = parser.parse_args()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            pairing_key = getpass.getpass("Ключ API: ")
        status, result = read_records(pairing_key, args.site, args.record_id)
    except (OSError, EOFError, ValueError, getpass.GetPassWarning, http.client.HTTPException):
        parser.exit(1, "Не удалось выполнить запрос. Проверьте ключ и статус API в passwordSafe.\n")
    if status != 200:
        parser.exit(1, f"API вернул HTTP {status}.\n")
    if args.record_id is None:
        for record in result["records"]:
            print(f"{record['id']}  {record['name']!r}")
        if not result["records"]:
            print("Нет разрешённых записей для этого сайта.")
    else:
        print("Пароль получен.")


if __name__ == "__main__":
    main()
