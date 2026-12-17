import http.client
import json
import socket
import ssl
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from password_manager_app import PasswordManagerApp
from utils.local_api import API_HOST, PASSWORD_PATH, LocalApiServer, configure_tls
from utils.local_api_client import read_records, read_vault_records


@unittest.skipUnless(ssl.HAS_PSK, "requires OpenSSL PSK")
class ClientConnectionTests(unittest.TestCase):
    def test_only_reset_during_connect_is_reported_as_tls_failure(self):
        fixture = "0" * 32 + "." + "0" * 64
        with patch("http.client.HTTPSConnection") as factory:
            connection = factory.return_value
            connection.connect.side_effect = ConnectionResetError
            with self.assertRaises(ssl.SSLError):
                read_records(fixture, None)
            connection.request.assert_not_called()
            connection.close.assert_called_once()

            connection.connect.side_effect = ConnectionRefusedError
            with self.assertRaises(ConnectionRefusedError):
                read_records(fixture, None)

            connection.connect.side_effect = None
            connection.request.side_effect = ConnectionResetError
            with self.assertRaises(ConnectionResetError):
                read_records(fixture, None)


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

    def test_full_vault_key_reads_all_pages_including_new_records_without_sites(self):
        self.app.save_setting("external_api_enabled", True)
        self.api.start()
        key = self.app.create_external_key("widget", full_vault=True)
        expected_ids = {self.allowed.id, self.denied.id}
        for index in range(33):
            last_record = self.app.save_record(f"Entry {index}", "", "", "sample", "sample", "")
            expected_ids.add(last_record.id)

        status, metadata = read_vault_records(key, limit=1, port=self.api.port)
        self.assertEqual(status, 200)
        self.assertNotIn("password", metadata["records"][0])

        status, page = read_vault_records(key, limit=32, include_passwords=True, port=self.api.port)
        self.assertEqual(status, 200)
        self.assertEqual(len(page["records"]), 32)
        self.assertEqual(page["next_offset"], 32)
        records = page["records"]
        status, page = read_vault_records(key, offset=page["next_offset"], include_passwords=True, port=self.api.port)
        self.assertEqual(status, 200)
        self.assertEqual(len(page["records"]), 3)
        self.assertIsNone(page["next_offset"])
        records_by_id = {record["id"]: record for record in records + page["records"]}
        self.assertEqual(records_by_id.keys(), expected_ids)
        self.assertEqual(records_by_id[last_record.id]["site"], "")
        self.assertTrue(records_by_id[last_record.id].get("password") == "sample")
        status, result = read_records(key, None, last_record.id, port=self.api.port)
        self.assertEqual(status, 200)
        self.assertTrue(result.get("password") == "sample")

    def test_full_vault_requests_require_the_right_key_and_scope(self):
        scoped_key = self.enable()
        self.assertEqual(read_vault_records(scoped_key, include_passwords=True, port=self.api.port)[0], 403)
        self.assertEqual(read_records(scoped_key, None, self.allowed.id, port=self.api.port)[0], 403)

        key = self.app.create_external_key("widget", full_vault=True)
        self.assertEqual(read_vault_records(key, limit=0, port=self.api.port)[0], 400)
        client_id = key.split(".")[0]
        wrong_key = f"{client_id}.{'00' * 32}"
        with self.assertRaises(ssl.SSLError):
            read_vault_records(wrong_key, include_passwords=True, port=self.api.port)

        self.app.revoke_external_key(client_id)
        with self.assertRaises(ssl.SSLError):
            read_vault_records(key, include_passwords=True, port=self.api.port)

        key = self.app.create_external_key("widget", full_vault=True)
        self.app.lock()
        with self.assertRaises(ssl.SSLError):
            read_vault_records(key, include_passwords=True, port=self.api.port)
