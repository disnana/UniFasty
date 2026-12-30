import contextlib
from dataclasses import FrozenInstanceError, replace
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from unifasty import Limits, Rate, Route, Rule, Runtime, TLS
from unifasty import __main__ as cli
from unifasty.config import ConfigError, ConfigPolicyError, compile_config, load_config, load_config_bytes


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.runtime = Runtime(app="sample:app")
        self.config = compile_config(self.runtime)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "config.json"

    def load(self, data):
        self.path.write_text(json.dumps(data), encoding="utf-8")
        return load_config(self.path)

    def test_round_trip(self):
        runtime = replace(
            self.runtime,
            listen="[::1]:0",
            hosts=("localhost", "127.0.0.1"),
            tls=TLS("local-cert", "local-key"),
            routes=(Route("events", "/events/", "sse", 5), Route("chat", "/chat", "websocket")),
        )
        data = compile_config(runtime)
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["required_capabilities"], ["http1", "sse", "tls", "websocket"])
        self.assertEqual(data["tls"], {"certificate_ref": "local-cert", "key_ref": "local-key"})
        self.assertEqual(data["routes"][0]["idle_seconds"], 5)
        self.assertNotIn("idle_seconds", data["routes"][1])
        self.assertEqual(self.load(data), data)
        with self.assertRaises(FrozenInstanceError):
            runtime.app = "other:app"

    def test_rejects_malformed_declared_values(self):
        for runtime, field in (
            (replace(self.runtime, app="sample.:app"), "app"),
            (replace(self.runtime, listen="127.0.0.1:65536"), "listen"),
            (replace(self.runtime, listen="::1:443"), "listen"),
            (replace(self.runtime, listen="[127.0.0.1]:443"), "listen"),
            (replace(self.runtime, hosts=["localhost"]), "hosts"),
            (replace(self.runtime, hosts=("localhost", "LOCALHOST")), "hosts"),
            (replace(self.runtime, hosts=("a..example",)), "hosts"),
            (replace(self.runtime, limits=Limits(body_bytes=True)), "body_bytes"),
            (replace(self.runtime, limits=Limits(queue_timeout_ms=0)), "queue_timeout_ms"),
            (replace(self.runtime, routes=(Route("events", "/events", "sse", -1),)), "idle_seconds"),
            (replace(self.runtime, routes=(Route("events", "/../events"),)), "prefix"),
            (replace(self.runtime, routes=(Route("events", "/%2eevents"),)), "prefix"),
            (replace(self.runtime, routes=(Route("events", "/events?test"),)), "prefix"),
            (replace(self.runtime, routes=(Route("events", "/events//"),)), "prefix"),
            (replace(self.runtime, routes=(Route("events", "/a"), Route("events", "/b"))), "id"),
            (replace(self.runtime, routes=(Route("events", "/a"), Route("chat", "/a"))), "prefix"),
            (replace(self.runtime, tls=TLS("/local/cert", "ref")), "certificate_ref"),
            (replace(self.runtime, required_capabilities=("tls",)), "required_capabilities"),
            (replace(self.runtime, required_capabilities=("http1", "http1")), "required_capabilities"),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ConfigError, field):
                compile_config(runtime)

    def test_rejects_non_p1_settings_at_both_boundaries(self):
        for options, field in (
            ({"workers": 2}, "workers"),
            ({"listen": "0.0.0.0:8443"}, "listen"),
            ({"listen": "[::ffff:127.0.0.1]:8443"}, "listen"),
            ({"required_capabilities": ("ja4",)}, "required_capabilities"),
            ({"limits": Limits(stream_buffer_bytes=512)}, "stream_buffer_bytes"),
            ({"limits": Limits(queue_per_worker=1024)}, "limits"),
            ({"limits": Limits(stream_buffer_bytes=1048576)}, "limits"),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ConfigPolicyError, field):
                compile_config(replace(self.runtime, **options))

        for name, value in (
            ("rates", [{"keys": ["ip"], "per_second": 20, "burst": 40}]),
            ("rules", [{"id": "method", "route": "events", "methods": ["POST"], "action": "deny"}]),
            ("databases", {"sqlite": [{"name": "cache", "path": "/tmp/cache.db",
                                        "max_connections": 4, "busy_timeout_ms": 100}]}),
            ("audit", {"required": True}),
            ("audit", {"required": False, "fasty_safety_baseline": "reviewed.json"}),
            ("workers", 2),
            ("listen", "0.0.0.0:8443"),
            ("required_capabilities", ["systemd_workers"]),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(ConfigPolicyError, name):
                self.load(dict(self.config, **{name: value}))

    def test_reserved_route_prefix(self):
        for prefix in ("/__unifasty", "/__unifasty/", "/__unifasty/probe"):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ConfigPolicyError, "prefix"):
                compile_config(replace(self.runtime, routes=(Route("reserved", prefix),)))
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ConfigPolicyError, "prefix"):
                self.load(dict(self.config, routes=[{"id": "reserved", "prefix": prefix, "mode": "http"}]))
        data = compile_config(replace(self.runtime, routes=(Route("normal", "/__unifasty-check"),)))
        self.assertEqual(self.load(data), data)

    def test_managed_config_round_trip_with_opt_in(self):
        runtime = replace(
            self.runtime,
            workers=2,
            routes=(Route("events", "/events"),),
            rates=(Rate(("ip", "route"), 20, 40), Rate(("global",), 200, 400)),
            rules=(Rule("method", "events", ("POST",), "deny"),),
        )
        with self.assertRaisesRegex(ConfigPolicyError, "workers"):
            compile_config(runtime)
        data = compile_config(runtime, managed=True)
        self.assertEqual(data["rules"], [{"id": "method", "route": "events", "methods": ["POST"], "action": "deny"}])
        self.assertEqual(data["rates"][0], {"keys": ["ip", "route"], "per_second": 20, "burst": 40})
        self.assertEqual(data["required_capabilities"], [
            "basic_waf", "http1", "ip_rate_limit", "route_rate_limit", "systemd_workers",
        ])
        payload = json.dumps(data).encode()
        self.path.write_bytes(payload)
        with self.assertRaisesRegex(ConfigPolicyError, "workers"):
            load_config(self.path)
        self.assertEqual(load_config(self.path, managed=True), data)
        self.assertEqual(load_config_bytes(payload, managed=True), data)

    def test_managed_config_rejects_invalid_policy_and_total_budgets(self):
        runtime = replace(self.runtime, workers=2, routes=(Route("events", "/events"),))
        method_rule = Rule("method", "events", ("POST",), "deny")
        rate = Rate(("ip", "route"), 20, 40)
        for options, field in (
            ({"workers": 17}, "workers"),
            ({"workers": 16}, "limits"),
            ({"limits": Limits(stream_buffer_bytes=2**19)}, "limits"),
            ({"listen": "0.0.0.0:8443"}, "listen"),
            ({"rules": (replace(method_rule, route="unknown"),)}, "rules"),
            ({"rules": (method_rule, method_rule)}, "rules"),
            ({"rules": (replace(method_rule, methods=("POST", "POST")),)}, "rules"),
            ({"rates": (replace(rate, keys=("global", "ip")),)}, "rates"),
            ({"rates": (replace(rate, keys=("ip", "ip")),)}, "rates"),
            ({"rates": (rate, replace(rate, keys=("route", "ip")))}, "rates"),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ConfigError, field):
                compile_config(replace(runtime, **options), managed=True)

        budget = Limits(in_flight_per_worker=48, long_lived_per_worker=8, queue_per_worker=8)
        self.assertEqual(compile_config(replace(runtime, workers=16, limits=budget), managed=True)["workers"], 16)

    def test_compiled_json_wire_rejections(self):
        for invalid in (
            b'{"app":"sample:app","app":"sample:other"}',
            b"\xff",
            b" " * (1 << 20) + b"{}",
            json.dumps(dict(self.config, schema_version=2)).encode(),
            json.dumps(dict(self.config, new_field=True)).encode(),
            json.dumps(dict(self.config, workers=1.0)).encode(),
        ):
            with self.subTest(prefix=invalid[:32]), self.assertRaises(ConfigError):
                self.path.write_bytes(invalid)
                load_config(self.path)

    def test_cli_emits_only_config_and_does_not_import_app(self):
        def import_config(module):
            self.assertEqual(module, "decl")
            print("discard configuration import output")
            return type("Decl", (), {"settings": self.runtime})

        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(cli, "_privileged", return_value=False), \
             patch.object(cli.importlib, "import_module", side_effect=import_config), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(cli.main(["check", "decl:settings", "--json"]), 0)
        self.assertEqual(json.loads(stdout.getvalue()), self.config)
        self.assertEqual(stderr.getvalue(), "")

    def test_cli_refuses_privileged_import_and_redacts_import_exception(self):
        commands = ["check", "decl:settings", "--json"]
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(cli, "_privileged", return_value=True), \
             patch.object(cli.importlib, "import_module") as import_module, \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(cli.main(commands), 3)
            import_module.assert_not_called()
        self.assertEqual(stdout.getvalue(), "")

        with patch.object(cli, "_privileged", return_value=False), \
             patch.object(cli.importlib, "import_module", side_effect=ValueError("internal-value")), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(cli.main(commands), 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertNotIn("internal-value", stderr.getvalue())

    def test_cli_check_managed(self):
        runtime = replace(self.runtime, workers=2)
        decl = type("Decl", (), {"settings": runtime})
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(cli, "_privileged", return_value=False), \
             patch.object(cli.importlib, "import_module", return_value=decl), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(cli.main(["check", "decl:settings", "--json"]), 3)
            self.assertEqual(cli.main(["check", "decl:settings", "--managed", "--json"]), 0)
        self.assertEqual(json.loads(stdout.getvalue()), compile_config(runtime, managed=True))


class StatusTest(unittest.TestCase):
    def setUp(self):
        self.data = {
            "version": 1,
            "updated_at_ms": 1_700_000_000_000,
            "status": "ok",
            "workers": [{"slot": 0, "unit": "unifasty-worker@0.service", "start_id": "ab" * 16,
                         "state": "running", "pid": 1000, "attempts_in_window": 1}],
        }

    def test_status_projection_tolerates_added_fields(self):
        extra_worker = dict(self.data["workers"][0], optional="ignored")
        self.assertEqual(cli._status_fields(dict(self.data, workers=[extra_worker], optional=True)), self.data)
        for invalid in (dict(self.data, version=2), dict(self.data, status="invalid"),
                        dict(self.data, workers=self.data["workers"] * 2)):
            with self.assertRaises(cli.StatusError):
                cli._status_fields(invalid)

    @unittest.skipUnless(sys.platform == "linux", "Linux のファイル権限を使用する")
    def test_status_cli_validates_permissions_and_wire(self):
        with tempfile.TemporaryDirectory() as target:
            root = Path(target)
            status = root / "status.json"
            status.write_text(json.dumps(self.data), encoding="utf-8")
            status.chmod(0o600)
            args = ["status", "--root", target, "--json"]
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(cli.main(args), 0)
            self.assertEqual(json.loads(stdout.getvalue()), self.data)

            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status.chmod(0o644)
                self.assertEqual(cli.main(args), 3)
                status.chmod(0o600)
                root.chmod(0o750)
                self.assertEqual(cli.main(args), 3)
                root.chmod(0o700)
                status.write_bytes(b" " * (1 << 20) + b"{}")
                self.assertEqual(cli.main(args), 5)
                status.unlink()
                status.symlink_to(root / "not-status")
                self.assertEqual(cli.main(args), 5)
                status.unlink()
                os.mkfifo(status, 0o600)
                self.assertEqual(cli.main(args), 3)
            self.assertEqual(stdout.getvalue(), "")
            self.assertNotIn("not-status", stderr.getvalue())
