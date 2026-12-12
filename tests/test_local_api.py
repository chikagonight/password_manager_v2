import http.client
import json
import socket
import ssl
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from password_manager_app import PasswordManagerApp
from utils.local_api import API_HOST, PASSWORD_PATH, LocalApiServer, configure_tls
from utils.local_api_client import read_records


@unittest.skipUnless(ssl.HAS_PSK, "requires OpenSSL PSK")
class LocalApiTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.app = PasswordManagerApp(data_dir=directory, legacy_records_path=directory / "records.json")
        self.app.create_vault("test vault password", "test vault password")
        self.allowed = self.app.save_record("Allowed", "", "alice", "sample", "sample", "https://example.test/a")
        self.denied = self.app.save_record("Denied", "", "bob", "", "", "https://example.test/")
        self.api = LocalApiServer(self.app, port=0)
        self.addCleanup(self.api.stop)

    def enable(self):
        self.app.save_setting("external_api_enabled", True)
        self.api.start()
        return self.app.create_external_key("test client", (self.allowed.id,))

    def test_scoped_search_and_password_over_loopback(self):
        key = self.enable()
        status, result = read_records(key, "https://example.test:443/b", port=self.api.port)
        self.assertEqual(status, 200)
        self.assertEqual(result, {"records": [{"id": self.allowed.id, "name": "Allowed", "login": "alice"}]})
        status, result = read_records(key, "https://example.test", self.allowed.id, port=self.api.port)
        self.assertEqual(status, 200)
        self.assertTrue(result.get("password") == "sample")
        for site in ("http://example.test", "https://a.example.test", "https://example.test:8443"):
            self.assertEqual(read_records(key, site, port=self.api.port), (200, {"records": []}))
        self.assertEqual(read_records(key, "https://example.test", self.denied.id, port=self.api.port)[0], 404)

    def test_changed_origin_requires_new_grant(self):
        key = self.enable()
        self.app.update_record(
            self.allowed.id, record_name="Allowed", service_name="", login="", password="", repeat_password="",
            url_link_service="https://other.test",
        )
        for site in ("https://example.test", "https://other.test"):
            self.assertEqual(read_records(key, site, self.allowed.id, port=self.api.port)[0], 404)

    def test_revocation_applies_after_client_has_completed_tls(self):
        key = self.enable()
        client_id, secret = key.split(".")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        configure_tls(context)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_psk_client_callback(lambda _hint: (client_id, bytes.fromhex(secret)))
        with closing(http.client.HTTPSConnection(API_HOST, self.api.port, context=context, timeout=5)) as connection:
            connection.connect()
            self.app.revoke_external_key(client_id)
            body = json.dumps({"site": "https://example.test", "id": self.allowed.id})
            connection.request("POST", PASSWORD_PATH, body, {"Content-Type": "application/json"})
            response = connection.getresponse()
            self.assertEqual(response.status, 403)
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
        with self.assertRaises(ssl.SSLError):
            read_records(key, "https://example.test", port=self.api.port)

    def test_paused_lock_and_disable_invalidate_access(self):
        self.assertFalse(self.app.settings["external_api_enabled"])
        key = self.enable()
        client_id = key.split(".")[0]
        self.app.pause_external_access(True)
        self.assertFalse(self.app.external_key_for(client_id))
        self.app.pause_external_access(False)
        self.assertEqual(read_records(key, "https://example.test", port=self.api.port)[0], 200)
        self.app.save_setting("external_api_enabled", False)
        self.app.save_setting("external_api_enabled", True)
        self.assertFalse(self.app.external_key_for(client_id))
        key = self.app.create_external_key("test client", (self.allowed.id,))
        self.app.lock()
        self.app.unlock("test vault password")
        self.assertFalse(self.app.external_key_for(key.split(".")[0]))
        port = self.api.port
        self.api.stop()
        with self.assertRaises(OSError):
            socket.create_connection((API_HOST, port), timeout=1).close()

    def test_wrong_key_fails_tls_without_reading_records(self):
        key = self.enable()
        client_id = key.split(".")[0]
        wrong_key = f"{client_id}.{'00' * 32}"
        with self.assertRaises(ssl.SSLError):
            read_records(wrong_key, "https://example.test", port=self.api.port)
