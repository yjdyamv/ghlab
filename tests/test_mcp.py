"""MCP facade tests: protocol shape and argument forwarding, no Ghidra involved."""

import contextlib
import io
import json
import os
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from ghlab import cli, config, mcp, protocol
from ghlab.client import RemoteError


class Fake:
    """Stands in for Client: records what the tools ask the daemon for."""

    def __init__(self, result=None, error=None, routes=None):
        self.calls = []
        self.result = {"ok": True} if result is None else result
        self.error = error
        self.routes = routes or {}

    def __call__(self, cmd, **params):
        self.calls.append((cmd, params))
        if self.error is not None:
            raise self.error
        if cmd in self.routes:
            return self.routes[cmd]
        return self.result


def handle(message, call=None, calls=None):
    """`mcp.handle` answers None for notifications; these tests never send one."""
    reply = mcp.handle(message, call if call is not None else Fake(), calls)
    assert reply is not None, message
    return reply


class ProtocolTest(unittest.TestCase):
    def test_initialize_announces_tools_and_resources(self):
        reply = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, Fake())
        self.assertEqual(reply["id"], 1)
        result = reply["result"]
        self.assertEqual(result["protocolVersion"], mcp.PROTOCOL_VERSION)
        self.assertIn("tools", result["capabilities"])
        self.assertIn("resources", result["capabilities"])
        self.assertEqual(result["serverInfo"]["name"], "ghlab")

    def test_notifications_get_no_response(self):
        # A notification has no id, so the daemon must not answer at all.
        self.assertIsNone(
            mcp.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}, Fake())
        )
        self.assertIsNone(mcp.handle({"jsonrpc": "2.0", "method": "ping"}, Fake()))

    def test_unknown_method_is_an_error(self):
        reply = handle({"jsonrpc": "2.0", "id": 7, "method": "nope"}, Fake())
        self.assertEqual(reply["error"]["code"], -32601)

    def test_tools_are_few_and_well_formed(self):
        tools = mcp.active_tools()
        # The point of the cap is "the facade stays a short list", not a fixed number:
        # raise it only when a daemon command that answers a question is missing here.
        self.assertLessEqual(len(tools), 47, "MCP facade should stay small")
        names = [t["name"] for t in tools]
        self.assertEqual(len(names), len(set(names)))
        for tool in tools:
            self.assertTrue(tool["name"].startswith("ghlab_"), tool["name"])
            self.assertGreater(len(tool["description"]), 40, tool["name"])
            schema = tool["inputSchema"]
            self.assertEqual(schema["type"], "object")
            self.assertIn("properties", schema)
            for key in schema.get("required", []):
                self.assertIn(
                    key, schema["properties"], f"{tool['name']} requires undeclared {key}"
                )

    def test_every_tool_maps_to_a_real_daemon_command(self):
        for tool in mcp.TOOLS:
            self.assertIn(tool["name"], mcp._COMMANDS, tool["name"])
            cmd = mcp._COMMANDS[tool["name"]]
            # `projects` is answered by the router itself, not by a daemon.
            if cmd == "projects":
                continue
            self.assertIn(cmd, protocol.COMMAND_NAMES, tool["name"])
            declared = set(protocol.SPECS[cmd].required) | set(protocol.SPECS[cmd].optional)
            for key in tool["inputSchema"]["properties"]:
                self.assertIn(key, declared, f"{tool['name']}.{key} is not a {cmd} parameter")

    def test_tools_list(self):
        reply = handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, Fake())
        self.assertEqual(len(reply["result"]["tools"]), len(mcp.active_tools()))


class ToolCallTest(unittest.TestCase):
    def test_digest_forwards_to_the_daemon(self):
        fake = Fake({"functions": 855})
        reply = handle(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "ghlab_digest", "arguments": {"binary": "a.exe", "top": 4}},
            },
            fake,
        )
        self.assertEqual(fake.calls, [("digest", {"binary": "a.exe", "top": 4})])
        self.assertFalse(reply["result"].get("isError"))
        self.assertEqual(json.loads(reply["result"]["content"][0]["text"]), {"functions": 855})

    def test_string_lists_become_lists(self):
        fake = Fake()
        handle(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "ghlab_find",
                    "arguments": {"binary": "a.exe", "import": "RegSetValueExW"},
                },
            },
            fake,
        )
        self.assertEqual(fake.calls[0][1]["import"], ["RegSetValueExW"])

    def test_none_arguments_are_dropped(self):
        fake = Fake()
        handle(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "ghlab_slice",
                    "arguments": {"binary": "a.exe", "to": "CreateProcessW", "from": None},
                },
            },
            fake,
        )
        self.assertNotIn("from", fake.calls[0][1])

    def test_unknown_tool_and_daemon_errors_are_flagged(self):
        reply = handle(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "nope", "arguments": {}},
            },
            Fake(),
        )
        self.assertTrue(reply["result"]["isError"])
        failing = Fake(error=RemoteError("daemon said no"))
        reply = handle(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "ghlab_digest", "arguments": {"binary": "a.exe"}},
            },
            failing,
        )
        self.assertTrue(reply["result"]["isError"])
        self.assertIn("daemon said no", reply["result"]["content"][0]["text"])


class ResourceTest(unittest.TestCase):
    def test_resources_cover_programs_and_each_binary(self):
        # the daemon returns plain names, but tolerate objects too
        for payload in (
            {"binaries": ["a.exe", "b.exe"]},
            {"binaries": [{"name": "a.exe"}, {"name": "b.exe"}]},
        ):
            reply = handle({"jsonrpc": "2.0", "id": 8, "method": "resources/list"}, Fake(payload))
            uris = [r["uri"] for r in reply["result"]["resources"]]
            self.assertIn("ghlab://programs", uris)
            self.assertIn("ghlab://program/a.exe/digest", uris)
            self.assertIn("ghlab://program/b.exe/notes", uris)

    def test_resources_survive_a_dead_daemon(self):
        reply = handle(
            {"jsonrpc": "2.0", "id": 11, "method": "resources/list"},
            Fake(error=RemoteError("down")),
        )
        uris = [r["uri"] for r in reply["result"]["resources"]]
        self.assertEqual(uris[0], "ghlab://programs")

    def test_read_program_digest(self):
        fake = Fake({"functions": 855})
        reply = handle(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "resources/read",
                "params": {"uri": "ghlab://program/a.exe/digest"},
            },
            fake,
        )
        self.assertEqual(fake.calls, [("digest", {"binary": "a.exe"})])
        self.assertIn("855", reply["result"]["content"][0]["text"])

    def test_unknown_resource_is_an_error(self):
        reply = handle(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "resources/read",
                "params": {"uri": "ghlab://nope"},
            },
            Fake(),
        )
        self.assertIn("error", reply)


class StdioTest(unittest.TestCase):
    def test_loop_answers_each_request_and_skips_notifications(self):
        lines = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            "",  # blank line
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            "{not json",
        ]
        out = io.StringIO()
        code = mcp.serve(io.StringIO("\n".join(lines) + "\n"), out, Fake())
        self.assertEqual(code, 0)
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2, None])
        self.assertEqual(replies[2]["error"]["code"], -32700)

    def test_a_slow_call_does_not_block_the_reader(self):
        """One 60 s decompile used to make the session deaf: no ping, no cancel."""
        gate = threading.Event()

        def call(cmd, **params):
            if cmd == "digest":
                gate.wait(5)
            return {"ok": True}

        lines = [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "ghlab_digest", "arguments": {"binary": "a.exe"}},
                }
            ),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ]
        out = io.StringIO()
        threading.Timer(0.2, gate.set).start()
        code = mcp.serve(io.StringIO(chr(10).join(lines) + chr(10)), out, call)
        self.assertEqual(code, 0)
        self.assertEqual([json.loads(x)["id"] for x in out.getvalue().splitlines()], [2, 1])

    def test_a_cancel_notification_while_a_call_runs_stops_it(self):
        """The notification has to overtake the call it cancels, so stdin must stay live."""
        read_fd, write_fd = os.pipe()
        stdin = os.fdopen(read_fd, "r", encoding="utf-8")
        out = io.StringIO()
        started, cancelled = threading.Event(), []
        seen = {}

        def call(cmd, **params):
            seen["rid"] = params.get("rid")
            started.set()
            for _ in range(500):
                if cancelled:
                    break
                time.sleep(0.01)
            return {"ok": True}

        def run():
            mcp.serve(stdin, out, call, cancel=cancelled.append)

        worker = threading.Thread(target=run)
        worker.start()
        write_fd and os.write(
            write_fd,
            (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "ghlab_digest", "arguments": {"binary": "a.exe"}},
                    }
                )
                + chr(10)
            ).encode("utf-8"),
        )
        self.assertTrue(started.wait(5))
        os.write(
            write_fd,
            (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": 1},
                    }
                )
                + chr(10)
            ).encode("utf-8"),
        )
        os.close(write_fd)
        worker.join(10)
        stdin.close()
        self.assertFalse(worker.is_alive())
        self.assertEqual(cancelled, [seen["rid"]])
        replies = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual([r["id"] for r in replies], [1])
        self.assertEqual(replies[0]["error"]["code"], -32800)


class StreamEncodingTest(unittest.TestCase):
    """MCP is UTF-8 on the wire; a cp936 stdin used to turn CJK arguments into surrogates."""

    def test_both_streams_are_reconfigured_to_utf8(self):
        seen = {}

        class Stream(io.StringIO):
            def __init__(self, name, text=""):
                super().__init__(text)
                self._name = name

            def reconfigure(self, **kwargs):
                seen[self._name] = kwargs

        stdin, stdout = Stream("stdin"), Stream("stdout")
        mcp.serve(stdin, stdout, Fake())
        self.assertEqual(seen["stdin"]["encoding"], "utf-8")
        self.assertEqual(seen["stdin"]["errors"], "replace")
        self.assertEqual(seen["stdout"]["encoding"], "utf-8")

    def test_a_stream_without_reconfigure_still_serves(self):
        out = io.StringIO()  # StringIO has no reconfigure
        request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        code = mcp.serve(io.StringIO(request + chr(10)), out, Fake())
        self.assertEqual(code, 0)
        self.assertIn("ghlab_decompile", out.getvalue())


class PromptTest(unittest.TestCase):
    def test_prompts_list(self):
        reply = handle({"jsonrpc": "2.0", "id": 20, "method": "prompts/list"}, Fake())
        prompts = {p["name"]: p for p in reply["result"]["prompts"]}
        self.assertEqual(set(prompts), {"triage", "diff-review"})
        self.assertTrue(prompts["triage"]["arguments"][0]["required"])

    def test_triage_prompt_inlines_the_digest_so_no_second_call_is_needed(self):
        fake = Fake(routes={"digest": {"binary": "a.exe", "functions": 7, "md5": "deadbeef"}})
        reply = handle(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "prompts/get",
                "params": {"name": "triage", "arguments": {"binary": "a.exe"}},
            },
            fake,
        )
        text = reply["result"]["messages"][0]["content"]["text"]
        self.assertEqual(fake.calls, [("digest", {"binary": "a.exe"})])
        self.assertIn("do not call ghlab_digest again", text)
        self.assertIn("ghlab_find", text)
        self.assertLess(len(text), 20000)

    def test_diff_prompt_inlines_the_diff(self):
        fake = Fake(routes={"diff": {"a": "x", "b": "y", "summary": {"matched": 3}}})
        reply = handle(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "prompts/get",
                "params": {"name": "diff-review", "arguments": {"a": "x", "b": "y"}},
            },
            fake,
        )
        self.assertIn(
            "do not call ghlab_diff again", reply["result"]["messages"][0]["content"]["text"]
        )

    def test_prompt_errors_are_reported_not_crashed(self):
        for params in (
            {"name": "triage", "arguments": {}},
            {"name": "diff-review", "arguments": {"a": "x"}},
            {"name": "nope", "arguments": {}},
        ):
            reply = handle(
                {"jsonrpc": "2.0", "id": 23, "method": "prompts/get", "params": params}, Fake()
            )
            self.assertEqual(reply["error"]["code"], -32000, params)

    def test_prompt_survives_a_dead_daemon(self):
        reply = handle(
            {
                "jsonrpc": "2.0",
                "id": 24,
                "method": "prompts/get",
                "params": {"name": "triage", "arguments": {"binary": "a.exe"}},
            },
            Fake(error=RemoteError("down")),
        )
        text = reply["result"]["messages"][0]["content"]["text"]
        self.assertIn("could not answer digest", text)
        self.assertIn("ghlab_find", text)


class ProgramResourceTest(unittest.TestCase):
    def test_programs_resource_merges_info(self):
        fake = Fake(
            routes={
                "binaries": {"binaries": ["a.exe"]},
                "info": {"md5": "abc", "functions": 12, "language": "x86:LE:64:default"},
            }
        )
        reply = handle(
            {
                "jsonrpc": "2.0",
                "id": 25,
                "method": "resources/read",
                "params": {"uri": "ghlab://programs"},
            },
            fake,
        )
        programs = json.loads(reply["result"]["content"][0]["text"])["programs"]
        self.assertEqual(
            programs,
            [
                {
                    "name": "a.exe",
                    "md5": "abc",
                    "language": "x86:LE:64:default",
                    "compiler": None,
                    "functions": 12,
                }
            ],
        )

    def test_program_resources_describe_themselves(self):
        fake = Fake(
            routes={
                "binaries": {"binaries": ["a.exe"]},
                "info": {"functions": 12, "language": "x86:LE:64:default"},
            }
        )
        reply = handle({"jsonrpc": "2.0", "id": 26, "method": "resources/list"}, fake)
        described = next(
            r for r in reply["result"]["resources"] if r["uri"] == "ghlab://program/a.exe/digest"
        )
        self.assertIn("one-shot triage", described["description"])
        self.assertIn("12", described["description"])


if __name__ == "__main__":
    unittest.main()

    def test_readme_counts_match_the_code(self):
        """A README that says "15 tools" while the code has 22 is worse than no README."""
        readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(mcp.TOOLS)} 个工具", readme)


class AutostartTest(unittest.TestCase):
    """Autostart happens mid-conversation, on the very stream the client is reading."""

    def target(self) -> config.Target:
        return config.Target(
            name="proj", url="http://127.0.0.1:8765", project_dir="/p", project_name="proj"
        )

    def test_starting_a_daemon_does_not_write_on_the_protocol_stream(self) -> None:
        def start(args):  # cmd_start narrates: that is the whole point of the guard
            print(f"ghlab: spawning pid 1 for {args.project_name}")
            return 0

        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cli, "cmd_start", start),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            self.assertTrue(mcp._start_target(self.target()))
        self.assertEqual(out.getvalue(), "")
        self.assertIn("starting it", err.getvalue())

    def test_a_daemon_that_will_not_start_is_false_not_an_exception(self) -> None:
        def start(args):
            raise OSError("no interpreter")

        err = io.StringIO()
        with (
            mock.patch.object(cli, "cmd_start", start),
            contextlib.redirect_stderr(err),
        ):
            self.assertFalse(mcp._start_target(self.target()))
        self.assertIn("autostart of proj failed", err.getvalue())


def call_tool_msg(name, arguments, mid=3):
    return {
        "jsonrpc": "2.0",
        "id": mid,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


class AnnotationTest(unittest.TestCase):
    """Clients auto-approve reads and prompt on writes only if we say which is which."""

    def setUp(self):
        os.environ.pop("GHLAB_MCP_WRITE", None)
        os.environ.pop("GHLAB_MCP_PROFILE", None)

    def tearDown(self):
        os.environ.pop("GHLAB_MCP_WRITE", None)
        os.environ.pop("GHLAB_MCP_PROFILE", None)

    def test_every_offered_tool_carries_boolean_hints(self):
        for tool in mcp.active_tools():
            hints = tool["annotations"]
            for key in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                self.assertIsInstance(hints[key], bool, f"{tool['name']}.{key}")
            self.assertTrue(hints["title"], tool["name"])

    def test_reads_are_read_only_and_note_is_not_destructive(self):
        hints = {t["name"]: t["annotations"] for t in mcp.active_tools()}
        self.assertTrue(hints["ghlab_decompile"]["readOnlyHint"])
        self.assertFalse(hints["ghlab_decompile"]["destructiveHint"])
        # ghlab_note writes a file, but it only ever appends: no confirmation needed.
        self.assertFalse(hints["ghlab_note"]["readOnlyHint"])
        self.assertFalse(hints["ghlab_note"]["destructiveHint"])

    def test_write_tools_are_hidden_until_asked_for(self):
        hidden = {t["name"] for t in mcp.active_tools()}
        for name in mcp._WRITE_TOOLS:
            self.assertNotIn(name, hidden)
        with mock.patch.dict(os.environ, {"GHLAB_MCP_WRITE": "1"}):
            hints = {t["name"]: t["annotations"] for t in mcp.active_tools()}
            for name in mcp._WRITE_TOOLS:
                self.assertIn(name, hints)
                self.assertFalse(hints[name]["readOnlyHint"])
                self.assertTrue(hints[name]["destructiveHint"])

    def test_a_hidden_tool_explains_the_switch_instead_of_unknown_tool(self):
        fake = Fake()
        reply = handle(call_tool_msg("ghlab_patch", {"binary": "a.exe", "addr": "0x1000"}), fake)
        self.assertTrue(reply["result"]["isError"])
        text = reply["result"]["content"][0]["text"]
        self.assertIn("GHLAB_MCP_WRITE", text)
        self.assertEqual(fake.calls, [], "a refused tool must not reach the daemon")

    def test_write_tool_forwards_once_enabled(self):
        with mock.patch.dict(os.environ, {"GHLAB_MCP_WRITE": "1"}):
            fake = Fake({"patched": True})
            reply = handle(
                call_tool_msg(
                    "ghlab_rename", {"binary": "a.exe", "target": "0x401000", "new": "dec"}
                ),
                fake,
            )
        self.assertFalse(reply["result"].get("isError"))
        self.assertEqual(
            fake.calls, [("rename", {"binary": "a.exe", "target": "0x401000", "new": "dec"})]
        )


class ProfileTest(unittest.TestCase):
    def setUp(self):
        os.environ.pop("GHLAB_MCP_PROFILE", None)

    def tearDown(self):
        os.environ.pop("GHLAB_MCP_PROFILE", None)

    def test_core_profile_is_the_workflow_not_the_catalogue(self):
        with mock.patch.dict(os.environ, {"GHLAB_MCP_PROFILE": "core"}):
            names = [t["name"] for t in mcp.active_tools()]
        self.assertEqual(sorted(names), sorted(mcp._CORE_TOOLS))
        self.assertLessEqual(len(names), 8)

    def test_core_profile_refuses_the_rest_with_the_way_out(self):
        with mock.patch.dict(os.environ, {"GHLAB_MCP_PROFILE": "core"}):
            reply = handle(call_tool_msg("ghlab_vtables", {"binary": "a.exe"}), Fake())
        self.assertTrue(reply["result"]["isError"])
        text = reply["result"]["content"][0]["text"]
        self.assertIn("GHLAB_MCP_PROFILE", text)
        self.assertIn("ghlab vtables", text)

    def test_unknown_profile_warns_on_stderr_and_stays_full(self):
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"GHLAB_MCP_PROFILE": "bogus"}):
            mcp._profile._warned = False  # ty: ignore[unresolved-attribute]
            with contextlib.redirect_stderr(err):
                names = [t["name"] for t in mcp.active_tools()]
            mcp._profile._warned = False  # ty: ignore[unresolved-attribute]
        self.assertIn("unknown GHLAB_MCP_PROFILE", err.getvalue())
        self.assertGreater(len(names), 8)


class CancelTest(unittest.TestCase):
    """A client that gives up must be able to stop the daemon, not just stop listening."""

    def test_cancel_reaches_the_daemon_and_the_call_answers_minus_32800(self):
        started, release = threading.Event(), threading.Event()
        cancelled: list[str] = []
        calls = mcp._InFlight(cancel=cancelled.append)
        answer: dict = {}

        def slow(cmd, **params):
            started.set()
            release.wait(5)
            return {"ok": True}

        def run():
            answer["reply"] = mcp.handle(
                call_tool_msg("ghlab_digest", {"binary": "a.exe"}), slow, calls
            )

        worker = threading.Thread(target=run)
        worker.start()
        self.assertTrue(started.wait(5))
        self.assertIsNone(
            mcp.handle(
                {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 3}},
                slow,
                calls,
            )
        )
        self.assertEqual(len(cancelled), 1)
        self.assertTrue(cancelled[0].startswith("mcp"), cancelled[0])
        release.set()
        worker.join(5)
        self.assertEqual(answer["reply"]["error"]["code"], -32800)
        self.assertEqual(calls.busy(), [])

    def test_the_rid_travels_with_the_call(self):
        fake = Fake()
        handle(call_tool_msg("ghlab_digest", {"binary": "a.exe"}), fake, mcp._InFlight())
        cmd, params = fake.calls[0]
        self.assertEqual(cmd, "digest")
        self.assertTrue(params["rid"].startswith("mcp"))
        self.assertEqual(params["binary"], "a.exe")

    def test_unknown_request_id_cancels_nothing(self):
        cancelled: list[str] = []
        calls = mcp._InFlight(cancel=cancelled.append)
        self.assertIsNone(
            mcp.handle(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": 99},
                },
                Fake(),
                calls,
            )
        )
        self.assertEqual(cancelled, [])

    def test_without_a_tracker_nothing_is_added_to_the_parameters(self):
        fake = Fake()
        handle(call_tool_msg("ghlab_digest", {"binary": "a.exe"}), fake)
        self.assertEqual(fake.calls, [("digest", {"binary": "a.exe"})])
