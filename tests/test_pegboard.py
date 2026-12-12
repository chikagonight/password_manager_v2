import io
import json
import ssl
import sys
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest.mock import patch

from password_manager_app import PasswordManagerApp
from password_safe.application import RegisterPegboard
from password_safe.ports import ValidationError
from utils import local_api_client
from utils.local_api import LocalApiServer
from utils.pegboard_native_host import HEADER, VaultConnection, serve

if sys.platform == "linux":
    from utils.chrome_native_messaging import HOST_NAME, ChromeNativeMessagingRegistry


@unittest.skipUnless(sys.platform == "linux", "Google Chrome registration is Linux-only")
class PegboardRegistrationTests(unittest.TestCase):
    def setUp(self):
        self.profile = Path(self.enterContext(tempfile.TemporaryDirectory())) / "custom Chrome data"
        self.host = Path(sys.executable).resolve()
        self.registration = RegisterPegboard(ChromeNativeMessagingRegistry(self.host), self.profile)

    def test_registration_is_idempotent_and_replacement_requires_confirmation(self):
        plan = self.registration.prepare("", "a" * 32)
        self.assertEqual(plan.manifest, self.profile / "NativeMessagingHosts" / f"{HOST_NAME}.json")
        self.assertTrue(self.registration.register(plan))
        original = plan.manifest.read_bytes()
        manifest = json.loads(original)
        self.assertEqual(manifest["name"], HOST_NAME)
        self.assertEqual(manifest["type"], "stdio")
        self.assertEqual(manifest["path"], str(self.host))
        self.assertEqual(manifest["allowed_origins"], ["chrome-extension://" + "a" * 32 + "/"])

        unchanged = self.registration.prepare("", "a" * 32)
        with patch("utils.chrome_native_messaging.atomic_write") as write:
            self.assertFalse(self.registration.register(unchanged))
            write.assert_not_called()

        conflict = self.registration.prepare("", "b" * 32)
        self.assertEqual(conflict.current, (str(self.host), manifest["allowed_origins"][0]))
        with self.assertRaises(ValidationError):
            self.registration.register(conflict)
        with patch("utils.atomic_file.os.replace", side_effect=OSError), self.assertRaises(OSError):
            self.registration.register(conflict, replace_existing=True)
        self.assertEqual(plan.manifest.read_bytes(), original)
        self.assertTrue(self.registration.register(conflict, replace_existing=True))
        self.assertEqual(json.loads(plan.manifest.read_bytes())["allowed_origins"], ["chrome-extension://" + "b" * 32 + "/"])

    def test_registration_checks_for_changes_since_confirmation(self):
        first = self.registration.prepare("", "a" * 32)
        raced = self.registration.prepare("", "b" * 32)
        self.registration.register(first)
        with self.assertRaises(ValidationError):
            self.registration.register(raced, replace_existing=True)
        self.assertTrue(self.registration.prepare("", "a" * 32).matches)

    def test_invalid_extension_ids_and_relative_paths_are_rejected(self):
        for extension_id in ("A" * 32, "q" * 32, "a" * 31, "a" * 32 + "\n"):
            with self.assertRaises(ValidationError):
                self.registration.prepare("", extension_id)
        with self.assertRaises(ValidationError):
            self.registration.prepare("relative/profile", "a" * 32)
        self.assertFalse(self.profile.exists())


@unittest.skipUnless(ssl.HAS_PSK, "requires OpenSSL PSK")
class PegboardHostTests(unittest.TestCase):
    def test_framed_session_uses_existing_tls_api_and_enforces_access(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        app = PasswordManagerApp(data_dir=directory, legacy_records_path=directory / "records.json")
        app.create_vault("demo vault passphrase", "demo vault passphrase")
        first = app.save_record("First", "", "alice", "fixture", "fixture", "https://example.test")
        second = app.save_record("Second", "", "", "", "", "")
        app.save_setting("external_api_enabled", True)
        api = LocalApiServer(app, port=0)
        api.start()
        self.addCleanup(api.stop)

        class Client:
            read_vault_records = staticmethod(partial(local_api_client.read_vault_records, port=api.port))
            read_records = staticmethod(partial(local_api_client.read_records, port=api.port))

        connection = VaultConnection(Client)
        request_id = 0

        def request(operation, **fields):
            nonlocal request_id
            request_id += 1
            payload = json.dumps({"requestId": request_id, "operation": operation, **fields}).encode()
            output = io.BytesIO()
            serve(connection, io.BytesIO(HEADER.pack(len(payload)) + payload), output)
            frame = output.getvalue()
            size, = HEADER.unpack_from(frame)
            self.assertEqual(size, len(frame) - HEADER.size)
            response = json.loads(frame[HEADER.size:])
            self.assertEqual(response.pop("requestId"), request_id)
            return response

        scoped = app.create_external_key("limited", (first.id,))
        self.assertEqual(request("connect", key=scoped), {"ok": False, "error": "scope"})
        full = app.create_external_key("Pegboard", full_vault=True)
        self.assertEqual(request("connect", key=full), {"ok": True})
        page = request("list", offset=0, limit=1)
        self.assertEqual(page["next_offset"], 1)
        last = request("list", offset=page["next_offset"], limit=1)
        self.assertIsNone(last["next_offset"])
        records = page["records"] + last["records"]
        self.assertEqual({record["id"] for record in records}, {first.id, second.id})
        self.assertTrue(all(set(record) == {"id", "name", "site", "login"} for record in records))
        self.assertTrue(request("password", id=first.id).get("password") == "fixture")
        app.revoke_external_key(full.partition(".")[0])
        self.assertEqual(request("password", id=first.id), {"ok": False, "error": "tls"})
        self.assertTrue(request("connect", key=app.create_external_key("Pegboard", full_vault=True))["ok"])
        app.lock()
        self.assertEqual(request("list", offset=0, limit=1), {"ok": False, "error": "tls"})
        api.stop()
        self.assertEqual(request("password", id=first.id), {"ok": False, "error": "offline"})
