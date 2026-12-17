"""Chrome Native Messaging adapter for the documented passwordSafe client."""

import http.client
import json
import re
import ssl
import struct
import sys
from contextlib import suppress

from utils import local_api_client

HEADER = struct.Struct("=I")
MAX_MESSAGE = 1024 * 1024
KEY_FORMAT = re.compile(r"[a-f0-9]{32}\.[a-f0-9]{64}")


def fail(error):
    return {"ok": False, "error": error}


def api_error(status):
    return fail({403: "scope", 404: "missing", 413: "size"}.get(status, "protocol"))


class VaultConnection:
    def __init__(self, client=local_api_client):
        self.client = client
        self.key = None

    def handle(self, request):
        operation = request.get("operation")
        try:
            if operation == "connect":
                self.key = None
                key = request.get("key")
                if not isinstance(key, str) or not KEY_FORMAT.fullmatch(key):
                    return fail("key")
                status, _ = self.client.read_vault_records(key, limit=1)
                if status != 200:
                    return api_error(status)
                self.key = key
                return {"ok": True}
            if self.key is None:
                return fail("disconnected")
            if operation == "list":
                offset, limit = request.get("offset"), request.get("limit")
                if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 100:
                    return fail("protocol")
                return self.list_records(offset, limit)
            if operation == "password":
                record_id = request.get("id")
                if not isinstance(record_id, str) or not record_id:
                    return fail("protocol")
                status, data = self.client.read_records(self.key, None, record_id)
                if status != 200:
                    return api_error(status)
                if not isinstance(data.get("password"), str):
                    return fail("protocol")
                return {"ok": True, "password": data["password"]}
        except ssl.SSLError:
            return fail("tls")
        except OSError:
            return fail("offline")
        except (ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException):
            return fail("protocol")
        return fail("protocol")

    def list_records(self, offset, limit):
        while True:
            status, data = self.client.read_vault_records(self.key, offset=offset, limit=limit)
            if status != 413 or limit == 1:
                break
            limit //= 2
        if status != 200:
            return api_error(status)
        next_offset = data["next_offset"]
        if next_offset is not None and (type(next_offset) is not int or next_offset <= offset):
            return fail("protocol")
        records = []
        for item in data["records"]:
            record = {field: item[field] for field in ("id", "name", "site", "login")}
            if not all(isinstance(value, str) for value in record.values()) or not record["id"]:
                return fail("protocol")
            records.append(record)
        return {"ok": True, "records": records, "next_offset": next_offset}


def serve(connection, source, destination):
    while True:
        header = source.read(HEADER.size)
        if len(header) != HEADER.size:
            return
        size, = HEADER.unpack(header)
        if not 0 < size <= MAX_MESSAGE:
            return
        payload = source.read(size)
        if len(payload) != size:
            return
        try:
            request = json.loads(payload)
        except (UnicodeError, ValueError):
            return
        if not isinstance(request, dict) or type(request.get("requestId")) is not int:
            return
        response = connection.handle(request) if connection else fail("runtime")
        encoded = json.dumps({**response, "requestId": request["requestId"]}, ensure_ascii=False).encode()
        if len(encoded) > MAX_MESSAGE:
            encoded = json.dumps({**fail("size"), "requestId": request["requestId"]}).encode()
        destination.write(HEADER.pack(len(encoded)))
        destination.write(encoded)
        destination.flush()


def main() -> None:
    connection = None
    try:
        if ssl.HAS_PSK:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            local_api_client.configure_tls(context)
            connection = VaultConnection(local_api_client)
    except OSError:
        pass
    with suppress(BrokenPipeError):
        serve(connection, sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    main()
