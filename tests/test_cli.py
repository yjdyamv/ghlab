"""CLI surface that does not need a daemon: version, help, script errors."""

import contextlib
import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest

# A developer usually exports GHLAB_URL while debugging; it collapses the project
# registry to one target, which is correct behaviour but wrong for config tests.
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from ghlab import cli


class CliTest(unittest.TestCase):
    def test_version_flag(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit) as ctx, redirect_stdout(out):
            cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("ghlab", out.getvalue())

    def test_help_lists_every_command_family(self):
        text = cli.build_parser().format_help()
        for cmd in ("digest", "find", "diff", "emulate", "campaign", "run", "mcp", "report"):
            self.assertIn(cmd, text)

    def test_missing_script_is_a_clean_error(self):
        with redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["run", "no-such-script.gh"]), 2)
        self.assertIn("no-such-script.gh", err.getvalue())

    def test_bad_set_argument_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "job.gh"
            script.write_text("ping\n", encoding="utf-8")
            with redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["run", str(script), "--set", "oops"]), 2)
            self.assertIn("K=V", err.getvalue())

    def test_dry_run_prints_the_plan_without_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "job.gh"
            script.write_text("# nothing to do\nping\ndigest $BIN\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = cli.main(["run", str(script), "--set", "BIN=a.exe", "--dry-run"])
            self.assertEqual(code, 0)
            self.assertIn("2 step(s) planned (dry run)", out.getvalue())

    def test_failing_script_exits_non_zero_and_names_the_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "job.gh"
            script.write_text("this-command-does-not-exist\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = cli.main(["run", str(script)])
            self.assertEqual(code, 1)
            self.assertIn("line 1", out.getvalue())

    def test_log_rotation_keeps_one_previous_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "ghlab.log"
            log.write_text("x" * 2048, encoding="utf-8")
            cli._rotate_log(log, limit=1024)
            self.assertFalse(log.exists())
            backup = Path(tmp) / "ghlab.log.1"
            self.assertTrue(backup.exists())
            self.assertEqual(backup.stat().st_size, 2048)
            # a fresh log is created by the daemon, so rotate again: one backup only
            log.write_text("y" * 2048, encoding="utf-8")
            cli._rotate_log(log, limit=1024)
            self.assertEqual(backup.read_text(encoding="utf-8")[0], "y")

    def test_small_log_is_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "ghlab.log"
            log.write_text("ok", encoding="utf-8")
            cli._rotate_log(log, limit=1024)
            self.assertTrue(log.exists())
            self.assertFalse((Path(tmp) / "ghlab.log.1").exists())


if __name__ == "__main__":
    unittest.main()


class SetupConfigTest(unittest.TestCase):
    """`ghlab setup` must be the only machine-specific step an agent needs."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ghlab-cfg-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = os.path.join(self.tmp, "config.json")
        self.env = mock.patch.dict(os.environ, {"GHLAB_CONFIG": self.path})
        self.env.start()
        self.addCleanup(self.env.stop)

    def run_cli(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = cli.main(list(argv))
        return code, buf.getvalue()

    def test_setup_rejects_a_fake_ghidra_folder(self):
        code, out = self.run_cli("setup", "--ghidra", self.tmp)
        self.assertEqual(code, 2)
        self.assertIn("does not look like a Ghidra install", out)

    def test_setup_writes_config_and_prints_mcp_snippets(self):
        ghidra = os.path.join(self.tmp, "ghidra")
        os.makedirs(os.path.join(ghidra, "support"))
        pathlib.Path(ghidra, "support", "analyzeHeadless").write_text("#!/bin/sh", encoding="utf-8")
        code, out = self.run_cli(
            "setup",
            "--ghidra",
            ghidra,
            "--project-dir",
            self.tmp,
            "--project-name",
            "wps",
            "--port",
            "8766",
        )
        self.assertEqual(code, 0)
        cfg = json.loads(pathlib.Path(self.path).read_text(encoding="utf-8"))
        self.assertEqual(cfg["ghidra"], ghidra)
        self.assertEqual(cfg["project_name"], "wps")
        self.assertEqual(cfg["port"], 8766)
        self.assertIn("mcpServers", out)
        self.assertIn("GHLAB_AUTOSTART", out)
        self.assertIn("ghlab.mcp", out)

    def test_doctor_reports_json_and_fails_without_a_daemon(self):
        code, out = self.run_cli(
            "doctor", "--url", "http://127.0.0.1:1/", "--json", "--project-dir", self.tmp
        )
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        names = {c["check"]: c for c in payload["checks"]}
        self.assertEqual(names["daemon"]["status"], "fail")
        self.assertEqual(names["project dir"]["status"], "ok")
        self.assertIn("versions", names)


class SetupExtrasTest(unittest.TestCase):
    """The offline/distribution half of setup: --install-skill and --wheels."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ghlab-extra-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)
        self.env = mock.patch.dict(
            os.environ, {"GHLAB_CONFIG": os.path.join(self.tmp, "config.json"), "HOME": self.home}
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(pathlib.Path, "home", return_value=pathlib.Path(self.home)).start()

    def run_cli(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = cli.main(list(argv))
        return code, buf.getvalue()

    def test_install_skill_writes_the_packaged_file_and_is_idempotent(self):
        code, out = self.run_cli("setup", "--install-skill")
        self.assertEqual(code, 0)
        dest = pathlib.Path(self.home, ".agents", "skills", "ghlab", "SKILL.md")
        self.assertTrue(dest.is_file())
        text = dest.read_text(encoding="utf-8")
        self.assertIn("name: ghlab", text)
        # LF only: the source template uses LF and a CRLF rewrite would churn git.
        self.assertNotIn("\r", text)
        code, out = self.run_cli("setup", "--install-skill")
        self.assertEqual(code, 0)
        self.assertIn("already current", out)

    def test_install_skill_dry_run_writes_nothing(self):
        code, out = self.run_cli("setup", "--install-skill", "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("would write", out)
        dest = pathlib.Path(self.home, ".agents", "skills", "ghlab", "SKILL.md")
        self.assertFalse(dest.exists())

    def _ghidra_with_wheels(self, tag="cp312", any_wheel=True):
        dist = pathlib.Path(self.tmp, "ghidra", "Ghidra", "Features", "PyGhidra", "pypkg", "dist")
        dist.mkdir(parents=True)
        (dist / f"jpype1-1.5.2-{tag}-{tag}-win_amd64.whl").write_text("x", encoding="utf-8")
        if any_wheel:
            (dist / "pyghidra-3.2.0-py3-none-any.whl").write_text("x", encoding="utf-8")
        return pathlib.Path(self.tmp, "ghidra")

    def test_wheels_dry_run_names_the_offline_installer(self):
        ghidra = self._ghidra_with_wheels()
        code, out = self.run_cli("setup", "--wheels", "--ghidra", str(ghidra), "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("--no-index", out)
        self.assertIn("--find-links", out)
        self.assertIn("jpype1", out)
        self.assertIn("pyghidra", out)

    def test_wheels_without_a_bundle_explains_itself(self):
        code, out = self.run_cli("setup", "--wheels", "--ghidra", self.tmp, "--dry-run")
        self.assertEqual(code, 2)
        self.assertIn("no bundled PyGhidra wheel directory", out)

    def test_wheels_reports_a_missing_interpreter_tag(self):
        ghidra = self._ghidra_with_wheels(tag="cp33", any_wheel=False)  # no usable wheel at all
        code, out = self.run_cli("setup", "--wheels", "--ghidra", str(ghidra), "--dry-run")
        self.assertEqual(code, 2)
        self.assertIn("no wheel for cp", out)


if __name__ == "__main__":
    unittest.main()


class ConfigIsolationTest(unittest.TestCase):
    """A test that writes config must never touch the real ~/.ghlab/config.json."""

    def test_setup_writes_only_the_configured_path(self):
        real = pathlib.Path(
            os.environ.get("GHLAB_CONFIG") or (pathlib.Path.home() / ".ghlab" / "config.json")
        )
        before = real.read_text(encoding="utf-8") if real.exists() else None
        tmp = tempfile.mkdtemp(prefix="ghlab-iso-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        ghidra = pathlib.Path(tmp, "ghidra")
        (ghidra / "support").mkdir(parents=True)
        (ghidra / "support" / "analyzeHeadless").write_text("x", encoding="utf-8")
        with (
            mock.patch.dict(os.environ, {"GHLAB_CONFIG": str(pathlib.Path(tmp, "c.json"))}),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            cli.main(["setup", "--ghidra", str(ghidra), "--project-dir", tmp])
        after = real.read_text(encoding="utf-8") if real.exists() else None
        self.assertEqual(before, after, "setup escaped GHLAB_CONFIG and wrote the real config")


class McpSnippetTest(unittest.TestCase):
    """The printed snippet must keep routing working: a pinned GHLAB_URL would not."""

    def setUp(self):
        os.environ.pop("GHLAB_URL", None)
        os.environ.pop("GHLAB_CONFIG", None)

    def snippet(self, cfg: dict):
        return cli._mcp_snippet(cfg)

    def test_one_project_pins_the_url(self):
        text = self.snippet({"project_dir": "/p", "project_name": "one", "port": 8765})
        self.assertIn("GHLAB_URL", text)
        self.assertNotIn("GHLAB_CONFIG", text)

    def test_many_projects_pass_the_config_instead(self):
        cfg = {
            "project_dir": "/p",
            "project_name": "one",
            "port": 8765,
            "default": "one",
            "projects": {
                "one": {"url": "http://127.0.0.1:8765", "project_dir": "/p", "project_name": "one"},
                "two": {"url": "http://127.0.0.1:8766", "project_dir": "/q", "project_name": "two"},
            },
        }
        text = self.snippet(cfg)
        self.assertIn("GHLAB_CONFIG", text)
        self.assertNotIn('"GHLAB_URL"', text, "a pinned URL would disable routing")
        self.assertIn("2 project(s)", text)


class StopByPortTest(unittest.TestCase):
    """`stop --port N` must target the daemon on that port, not the default one.

    Regression: it read the default project's pidfile, so stopping a throwaway
    daemon on a temp port signalled whatever was running on port 8766.
    """

    def setUp(self):
        os.environ.pop("GHLAB_URL", None)
        os.environ.pop("GHLAB_CONFIG", None)
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.one = root / "one"
        self.two = root / "two"
        for path, port in ((self.one, 9201), (self.two, 9202)):
            path.mkdir()
            (path / ".ghlab.pid").write_text(
                json.dumps({"pid": 111, "port": port, "stamp": "x"}), encoding="utf-8"
            )
        cfg = {
            "project_dir": str(self.one),
            "project_name": "one",
            "port": 9201,
            "default": "one",
            "projects": {
                "one": {"url": "http://127.0.0.1:9201", "project_dir": str(self.one)},
                "two": {"url": "http://127.0.0.1:9202", "project_dir": str(self.two)},
            },
        }
        self.cfg_file = root / "config.json"
        self.cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
        self.env = mock.patch.dict(os.environ, {"GHLAB_CONFIG": str(self.cfg_file)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_picks_the_pidfile_whose_port_matches(self):
        self.assertEqual(cli._pidfile_by_port(9202), self.two / ".ghlab.pid")
        self.assertEqual(cli._pidfile_by_port(9201), self.one / ".ghlab.pid")

    def test_unknown_port_is_not_guessed(self):
        self.assertIsNone(cli._pidfile_by_port(9999))

    def test_netstat_wildcard_listener_counts(self):
        # a daemon on 8771 was reported as "nothing listening" because the match
        # looked for the literal "127.0.0.1:8771" and netstat lists 0.0.0.0 / [::]
        out = "\n".join(
            [
                "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       2148",
                "  TCP    0.0.0.0:8766           0.0.0.0:0              LISTENING       42",
                "  TCP    [::]:8771              [::]:0                 LISTENING       18704",
                "  TCP    127.0.0.1:8771         127.0.0.1:56444        TIME_WAIT       0",
            ]
        )
        self.assertEqual(cli._parse_netstat(out, "127.0.0.1", 8771), 18704)
        self.assertEqual(cli._parse_netstat(out, "127.0.0.1", 8766), 42)
        self.assertIsNone(cli._parse_netstat(out, "127.0.0.1", 9999))
        self.assertIsNone(
            cli._parse_netstat(
                "  TCP    10.0.0.9:8771  0.0.0.0:0  LISTENING  7", "127.0.0.1", 8771
            ),
            "a listener on another interface is not this host's daemon",
        )

    def test_stop_parser_does_not_inherit_a_project_dir(self):
        parser = cli.build_parser()
        args = parser.parse_args(["stop", "--port", "9202"])
        self.assertIsNone(args.project_dir, "stop must resolve the project from the port")

    def test_every_daemon_command_gets_a_real_project_dir(self):
        # parents=[] shares action objects, so a stop-only default leaked into the
        # others: doctor crashed on Path(None) and `start` passed None to the child.
        parser = cli.build_parser()
        for cmd in ("serve", "start", "status", "doctor"):
            with self.subTest(cmd=cmd):
                self.assertIsInstance(parser.parse_args([cmd]).project_dir, str)


class SelfTestTest(unittest.TestCase):
    """`selftest` is the CI stand-in: it must report, not run, in these tests."""

    def _result(self, **over: object) -> dict:
        base = {
            "tier": "offline",
            "ok": True,
            "timed_out": False,
            "tests": 738,
            "failures": 0,
            "errors": 0,
            "skipped": 87,
            "ms": 12900,
            "tail": [],
        }
        base.update(over)
        return base

    def _run(self, argv: list[str], result=None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cli, "_selftest_run", return_value=result or self._result()),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_offline_tier_only_by_default(self):
        seen: list[str] = []

        def fake(root, pattern, extra, timeout):
            seen.append(pattern)
            return self._result()

        with (
            mock.patch.object(cli, "_selftest_run", side_effect=fake),
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()),
        ):
            code = cli.main(["selftest"])
        self.assertEqual(code, 0)
        self.assertEqual(seen, ["test_*.py"])
        self.assertIn("738 tests, 0 failed", out.getvalue())
        self.assertIn("all tiers passed", out.getvalue())

    def test_live_flag_adds_the_daemon_tier(self):
        seen: list[tuple[str, dict]] = []

        def fake(root, pattern, extra, timeout):
            seen.append((pattern, extra))
            return self._result()

        with (
            mock.patch.object(cli, "_selftest_run", side_effect=fake),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            code = cli.main(["selftest", "--live"])
        self.assertEqual(code, 0)
        self.assertEqual([p for p, _ in seen], ["test_*.py", "test_live*.py"])
        self.assertEqual(seen[1][1], {"GHLAB_LIVE": "1"})

    def test_failure_shows_the_tail_and_exits_one(self):
        bad = self._result(
            ok=False,
            failures=1,
            tail=["FAIL: test_x (tests.test_x.X)", "AssertionError: 3 != 4", "FAILED (failures=1)"],
        )
        code, out, _ = self._run(["selftest"], bad)
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)
        self.assertIn("AssertionError: 3 != 4", out)
        self.assertIn("bug report", out)

    def test_json_carries_the_same_facts(self):
        code, out, _ = self._run(["selftest", "--json"])
        payload = json.loads(out)
        self.assertEqual(code, 0)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["tiers"][0]["tier"], "offline")
        self.assertEqual(payload["tiers"][0]["tests"], 738)

    def test_outside_a_checkout_it_says_so_instead_of_pretending(self):
        with (
            mock.patch.object(cli, "_repo_root", return_value=None),
            redirect_stderr(io.StringIO()) as err,
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(cli.main(["selftest"]), 2)
        self.assertIn("no test tree", err.getvalue())

    def test_all_skipped_is_a_hint_not_a_failure(self):
        code, out, _ = self._run(
            ["selftest"], self._result(tests=31, skipped=31, ms=400)
        )
        self.assertEqual(code, 0)
        self.assertIn("every test skipped", out)
