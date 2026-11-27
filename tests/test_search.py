"""A whole-program decompiled-source search, over the same disk cache `decompile` fills.

The point of the sidecar: a cache file is named by a hash of md5+address+prototype+
comments, so on its own a directory of `.c` files cannot be traced back to a name or
address.  Without that, a search could find source it could not attribute to a
function.  `cmd_search` is driven here against fakes so the attribution, the reuse of
the cache, and the `--refresh` path are all pinned without a Ghidra install.
"""

import pathlib
import tempfile
import unittest
from unittest import mock

from ghlab import session


class FakeFunction:
    def __init__(self, name, addr, code, external=False, thunk=False):
        self._name = name
        self._addr = addr
        self._code = code
        self._external = external
        self._thunk = thunk
        self.decompiled = 0

    def getName(self):
        return self._name

    def getEntryPoint(self):
        return self._addr

    def isExternal(self):
        return self._external

    def isThunk(self):
        return self._thunk


class FakeFunctionManager:
    def __init__(self, functions):
        self._functions = functions

    def getFunctions(self, _forward):
        return iter(self._functions)


class FakeProgram:
    def __init__(self, functions):
        self._fm = FakeFunctionManager(functions)

    def getExecutableMD5(self):
        return "md5-search"

    def getFunctionManager(self):
        return self._fm


class FakeResult:
    def __init__(self, code):
        self._code = code

    def decompileCompleted(self):
        return True

    def getDecompiledFunction(self):
        return mock.Mock(getC=lambda: self._code)


class FakeDecompiler:
    def __init__(self, codes):
        self._codes = codes
        self.calls = 0

    def decompileFunction(self, fn, timeout, monitor):
        self.calls += 1
        return FakeResult(self._codes[fn.getName()])


class SearchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(session, "_project_dir", pathlib.Path(self.tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)

        self.functions = [
            FakeFunction("decrypt", "0x1000", "int decrypt(void) {\n  return strcmp(a, b);\n}\n"),
            FakeFunction("plain", "0x2000", "int plain(void) {\n  return 0;\n}\n"),
            FakeFunction("thunky", "0x3000", "thunk", thunk=True),
            FakeFunction("ext", "0x4000", "ext", external=True),
        ]
        self.decomp = FakeDecompiler({f.getName(): f._code for f in self.functions})
        self.entry = {"program": FakeProgram(self.functions), "decomp": self.decomp}

    def _run(self, **params):
        params.setdefault("binary", "a.exe")
        with (
            mock.patch.object(session, "_entry", return_value=self.entry),
            mock.patch.object(
                session, "_decomp_cache_key", side_effect=lambda _e, fn: "key-" + fn.getName()
            ),
            mock.patch.object(session, "_cache_meta", side_effect=self._meta),
        ):
            return session.cmd_search(params)

    def _meta(self, fn):
        return {"binary": "a.exe", "name": fn.getName(), "addr": str(fn.getEntryPoint())}

    def test_it_finds_a_hit_and_attributes_it_to_a_function(self):
        out = self._run(regex="strcmp")
        self.assertEqual(out["matched"], 1)
        self.assertEqual(out["hits"][0]["name"], "decrypt")
        self.assertEqual(out["hits"][0]["addr"], "0x1000")
        self.assertEqual(out["hits"][0]["hits"], 1)

    def test_externals_and_thunks_are_skipped(self):
        out = self._run(regex=".")
        names = {h["name"] for h in out["hits"]}
        self.assertEqual(names, {"decrypt", "plain"})
        self.assertEqual(self.decomp.calls, 2)

    def test_a_second_search_reuses_the_cache_and_decompiles_nothing(self):
        self._run(regex="strcmp")
        self.assertEqual(self.decomp.calls, 2)  # decrypt + plain, built once
        self.decomp.calls = 0
        out = self._run(regex="strcmp")
        self.assertEqual(self.decomp.calls, 0)
        self.assertEqual(out["functions_cached"], 2)
        self.assertEqual(out["functions_decompiled"], 0)
        self.assertEqual(out["matched"], 1)

    def test_refresh_rebuilds_every_function(self):
        self._run(regex="strcmp")
        self.decomp.calls = 0
        out = self._run(regex="strcmp", refresh=True)
        self.assertEqual(self.decomp.calls, 2)
        self.assertEqual(out["functions_decompiled"], 2)

    def test_limit_stops_after_enough_matching_functions(self):
        out = self._run(regex="int", limit=1)
        self.assertEqual(out["matched"], 1)

    def test_context_is_carried_into_the_hit_lines(self):
        out = self._run(regex="strcmp", context=1)
        self.assertEqual([n["line"] for n in out["hits"][0]["lines"][0]["near"]], [1, 3])

    def test_a_function_whose_decompiler_fails_is_counted_not_fatal(self):
        self.decomp.decompileFunction = mock.Mock(side_effect=RuntimeError("boom"))
        out = self._run(regex="strcmp")
        self.assertEqual(out["matched"], 0)
        self.assertEqual(out["functions_unreadable"], 2)


if __name__ == "__main__":
    unittest.main()
