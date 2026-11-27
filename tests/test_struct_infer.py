"""`struct`: the inference half, which is pure Python and therefore testable.

The Ghidra half (`cmd_struct` reading p-code, `_install_struct` building a
`StructureDataType`) is exercised by the live suite; what can go wrong silently is
the layout arithmetic and the width vote, so that lives here.
"""

import sys
import types
import unittest
from unittest import mock

from ghlab import session
from ghlab.session import (
    _align,
    _infer_struct,
    _install_struct,
    _parse_field_names,
    _parse_overrides,
)


def row(offset, base="__param", size=4, op="load"):
    return {"offset": offset, "base": base, "size": size, "op": op, "kind": "param"}


class OverridesTest(unittest.TestCase):
    def test_a_single_override(self):
        self.assertEqual(_parse_overrides("0x18=float"), {0x18: "float"})

    def test_several_and_pointer_types(self):
        self.assertEqual(
            _parse_overrides("0x18=float, 0x20=void *"), {0x18: "float", 0x20: "void *"}
        )

    def test_empty_is_empty(self):
        self.assertEqual(_parse_overrides(None), {})
        self.assertEqual(_parse_overrides(""), {})

    def test_junk_names_the_offender(self):
        with self.assertRaises(ValueError) as ctx:
            _parse_overrides("0x18")
        self.assertIn("'0x18'", str(ctx.exception))
        self.assertIn("OFFSET=TYPE", str(ctx.exception))


class FieldNamesTest(unittest.TestCase):
    def test_a_name_and_a_type(self):
        names, types = _parse_field_names("0x18=refcount:int")
        self.assertEqual(names, {0x18: "refcount"})
        self.assertEqual(types, {0x18: "int"})

    def test_a_pointer_type_survives(self):
        _, types = _parse_field_names("0x20=next:Foo *")
        self.assertEqual(types, {0x20: "Foo *"})

    def test_a_lone_type_can_stand_in_for_types(self):
        # `0x8=float` (no colon) is a width override with no name
        names, types = _parse_field_names("0x8=float")
        self.assertEqual(names, {0x8: "float"})
        self.assertEqual(types, {})

    def test_empty(self):
        self.assertEqual(_parse_field_names(None), ({}, {}))
        self.assertEqual(_parse_field_names(""), ({}, {}))

    def test_an_empty_name_is_refused(self):
        with self.assertRaises(ValueError) as ctx:
            _parse_field_names("0x18=:int")
        self.assertIn("0x18=:int", str(ctx.exception))

    def test_junk_names_the_offender(self):
        with self.assertRaises(ValueError) as ctx:
            _parse_field_names("0x18")
        self.assertIn("OFFSET=NAME:TYPE", str(ctx.exception))


class InferNamedTest(unittest.TestCase):
    def test_named_fields_are_used_and_the_rest_fall_back(self):
        rows = [row("0x0"), row("0x4"), row("0x8")]
        spec = _infer_struct(rows, "Foo", "__param", field_names={0x4: "count"})
        names = [f["name"] for f in spec["fields"]]
        self.assertEqual(names, ["field_0x0", "count", "field_0x8"])

    def test_a_name_and_a_type_override_together(self):
        rows = [row("0x4")]
        spec = _infer_struct(
            rows, "Foo", "__param", overrides={0x4: "double"}, field_names={0x4: "ratio"}
        )
        self.assertEqual(spec["fields"][0]["name"], "ratio")
        self.assertEqual(spec["fields"][0]["type"], "double")


class AlignTest(unittest.TestCase):
    def test_rounds_up(self):
        self.assertEqual(_align(0, 8), 0)
        self.assertEqual(_align(1, 8), 8)
        self.assertEqual(_align(0x19, 8), 0x20)


class InferTest(unittest.TestCase):
    def test_widths_become_types(self):
        rows = [row("0x0", size=1), row("0x4", size=2), row("0x8", size=4), row("0x10", size=8)]
        spec = _infer_struct(rows, "Foo", "__param")
        self.assertEqual([f["type"] for f in spec["fields"]], ["byte", "ushort", "int", "longlong"])
        self.assertEqual(spec["size"], 0x18)

    def test_the_majority_width_wins(self):
        rows = [row("0x8", size=4), row("0x8", size=4), row("0x8", size=1)]
        spec = _infer_struct(rows, "Foo", "__param")
        self.assertEqual(spec["fields"][0]["type"], "int")
        self.assertEqual(spec["fields"][0]["widths"], {1: 1, 4: 2})

    def test_gaps_are_materialised_so_offsets_survive(self):
        spec = _infer_struct([row("0x10"), row("0x10", size=8, op="store")], "Foo", "__param")
        text = spec["decl"]
        self.assertIn("byte gap_0x0[0x10];", text)
        self.assertIn("int          field_0x10;  // 1 load(s), 1 store(s)", text)
        self.assertIn("byte gap_0x14[0x4];", text)
        self.assertEqual(spec["size"], 0x18)

    def test_an_override_beats_the_width(self):
        spec = _infer_struct([row("0x8")], "Foo", "__param", {0x8: "float"})
        self.assertEqual(spec["fields"][0]["type"], "float")

    def test_a_negative_offset_is_not_a_field(self):
        spec = _infer_struct([row("-0x8"), row("0x0")], "Foo", "__param")
        self.assertEqual([f["offset"] for f in spec["fields"]], [0])
        self.assertEqual(spec["confidence"], "single-field")

    def test_another_base_is_ignored(self):
        spec = _infer_struct([row("0x0", base="__other")], "Foo", "__param")
        self.assertEqual(spec["fields"], [])
        self.assertEqual(spec["confidence"], "none")
        self.assertIn("no field access", spec["decl"])

    def test_an_unknown_width_becomes_a_byte_array(self):
        spec = _infer_struct([row("0x0", size=16)], "Foo", "__param")
        self.assertEqual(spec["fields"][0]["type"], "byte[16]")

    def test_the_decl_is_parseable_shape(self):
        spec = _infer_struct([row("0x0"), row("0x4")], "Ctx", "__param")
        lines = spec["decl"].split("\n")
        self.assertEqual(lines[0], "struct Ctx {")
        self.assertEqual(lines[-1], "};")
        self.assertEqual(spec["confidence"], "measured")
        self.assertEqual(spec["name"], "Ctx")
        self.assertEqual(spec["base"], "__param")


class InstallStructTest(unittest.TestCase):
    """`_install_struct` cannot run without a JVM, but its *call shape* can be checked.

    On the first real `struct --create` run jpype found no overload, because
    `StructureDataType.add` takes (DataType, int offset, name, comment) and the call
    passed the offset first.  A fake `ghidra.program.model.data` pins the order.
    """

    def _modules(self, seen):
        class Structure:
            def __init__(self, name, size, manager):
                self.name = name
                self.size = size
                self.added = []
                self.length = size

            def insertAtOffset(self, *args):
                self.added.append(args)
                seen["struct"] = self

            def setLength(self, length):
                self.length = length

            def getPathName(self):
                return f"/{self.name}"

        data = types.ModuleType("ghidra.program.model.data")
        data.StructureDataType = Structure
        data.PointerDataType = type("PointerDataType", (), {})
        for java in ("IntegerDataType", "LongLongDataType", "WordDataType"):
            setattr(data, java, type(java, (), {}))
        data.DataTypeConflictHandler = type("H", (), {"REPLACE_HANDLER": "replace"})
        data.__all__ = []
        chain = {}
        for name in ("ghidra", "ghidra.program", "ghidra.program.model"):
            chain[name] = types.ModuleType(name)
            chain[name].__path__ = []
        chain["ghidra.program.model.data"] = data
        chain["ghidra.program"].model = chain["ghidra.program.model"]
        chain["ghidra.program.model"].data = data
        chain["ghidra"].program = chain["ghidra.program"]
        return chain

    def test_the_field_is_added_type_first(self):
        seen = {}

        class Manager:
            def addDataType(self, struct, handler):
                seen["handler"] = handler
                seen["size"] = struct.size

        class Program:
            def getDataTypeManager(self):
                return Manager()

        spec = {
            "name": "Foo",
            "size": 16,
            "fields": [
                {
                    "offset": 0,
                    "name": "field_0x0",
                    "type": "longlong",
                    "size": 8,
                    "loads": 1,
                    "stores": 0,
                },
                {
                    "offset": 8,
                    "name": "field_0x8",
                    "type": "void *",
                    "size": 8,
                    "loads": 2,
                    "stores": 1,
                },
            ],
        }
        with mock.patch.dict(sys.modules, self._modules(seen)):
            path = _install_struct(Program(), spec)
        self.assertEqual(path, "/Foo")
        self.assertEqual(seen["handler"], "replace")
        struct = seen["struct"]
        # insertAtOffset(offset, DataType, length, name, comment) -- offset is args[0]
        self.assertEqual([call[0] for call in struct.added], [0, 8])
        self.assertEqual(struct.added[0][1].__class__.__name__, "LongLongDataType")
        self.assertEqual(struct.added[1][1].__class__.__name__, "PointerDataType")
        self.assertEqual(struct.added[0][3], "field_0x0")
        self.assertIn("1 load(s)", struct.added[0][4])
        self.assertEqual(seen["size"], 16)

    def test_a_runaway_size_is_refused_with_a_readable_message(self):
        # a poisoned base gives a size in the billions; Ghidra's int-length
        # constructor then raises a bare `OverflowError: Cannot convert value to
        # Java int`. Refuse earlier, and name the fix.
        class Manager:
            def addDataType(self, struct, handler):
                raise AssertionError("must not reach addDataType")

        class Program:
            def getDataTypeManager(self):
                return Manager()

        spec = {
            "name": "Bad_t",
            "size": 0x1400000F8,
            "fields": [{"offset": 0, "name": "x", "type": "int", "loads": 1, "stores": 0}],
        }
        with (
            mock.patch.dict(sys.modules, self._modules({})),
            self.assertRaises(ValueError) as ctx,
        ):
            _install_struct(Program(), spec)
        self.assertIn("0x1400000f8", str(ctx.exception).lower())
        self.assertIn("--base", str(ctx.exception))


class StructCreateOrderTest(unittest.TestCase):
    """`struct --create` must save *after* the transaction: Ghidra answers a save
    inside an open transaction with "Unable to lock due to active transaction".

    The first real run got exactly that from all three save paths, so the order is
    pinned here with fakes instead of a JVM.
    """

    def test_the_save_happens_after_the_transaction_closes(self):
        events = []

        class Decomp:
            def decompileFunction(self, fn, timeout, monitor):
                class Res:
                    def decompileCompleted(self):
                        return True

                    def getHighFunction(self):
                        return object()

                return Res()

        entry = {"program": object(), "decomp": Decomp()}

        class Fn:
            def getName(self):
                return "FUN_1"

            def getPrototypeString(self, _a, _b):
                return "undefined FUN_1(void)"

        rows = [row(0x0, base="param_1", size=8), row(0x8, base="param_1", size=8)]

        import contextlib as _ctx

        @_ctx.contextmanager
        def fake_edit(_program, _reason="ghlab"):
            events.append("begin")
            try:
                yield
            finally:
                events.append("end")

        def fake_install(_program, spec):
            events.append("install")
            self.assertEqual(spec["name"], "Foo_t")
            return "/Foo_t"

        def fake_save(_program, _message, entry=None):
            events.append("save")
            self.assertIn("end", events, "save ran inside the transaction")
            return "domain.save(monitor)"

        with (
            mock.patch.object(session, "_entry", return_value=entry),
            mock.patch.object(session, "_function", return_value=Fn()),
            mock.patch.object(session, "_param_accesses", return_value=rows),
            mock.patch.object(session, "_edit", fake_edit),
            mock.patch.object(session, "_install_struct", fake_install),
            mock.patch.object(session, "_save", fake_save),
            mock.patch.object(
                session,
                "_infer_struct",
                return_value={
                    "name": "Foo_t",
                    "base": "param_1",
                    "size": 16,
                    "fields": [{"offset": 0}],
                    "decl": "",
                    "confidence": "measured",
                },
            ),
        ):
            out = session.cmd_struct(
                {"binary": "a.exe", "target": "FUN_1", "base": "param_1", "create": True}
            )
        self.assertEqual(events, ["begin", "install", "end", "save"])
        self.assertEqual(out["created"], "/Foo_t")
        self.assertEqual(out["saved_via"], "domain.save(monitor)")


class StructFieldsWireTest(unittest.TestCase):
    """`struct --fields` must reach `_infer_struct` as names *and* type overrides."""

    def test_fields_are_split_into_names_and_overrides(self):
        seen = {}

        def fake_infer(rows, name, base, overrides=None, field_names=None):
            seen["overrides"] = overrides
            seen["field_names"] = field_names
            return {
                "name": name,
                "base": base,
                "size": 0,
                "fields": [],
                "decl": "",
                "confidence": "none",
            }

        class Decomp:
            def decompileFunction(self, fn, timeout, monitor):
                class Res:
                    def decompileCompleted(self):
                        return True

                    def getHighFunction(self):
                        return object()

                return Res()

        class Fn:
            def getName(self):
                return "FUN_1"

            def getPrototypeString(self, _a, _b):
                return "void FUN_1(void)"

        with (
            mock.patch.object(
                session, "_entry", return_value={"program": object(), "decomp": Decomp()}
            ),
            mock.patch.object(session, "_function", return_value=Fn()),
            mock.patch.object(session, "_param_accesses", return_value=[row(0x8, base="p")]),
            mock.patch.object(session, "_infer_struct", side_effect=fake_infer),
        ):
            session.cmd_struct(
                {
                    "binary": "a.exe",
                    "target": "FUN_1",
                    "base": "p",
                    "fields": "0x8=count:int,0x10=next:Foo *",
                    "types": "0x8=ushort",
                }
            )
        self.assertEqual(seen["field_names"], {0x8: "count", 0x10: "next"})
        # fields' type wins over the older `types` spelling for the same offset
        self.assertEqual(seen["overrides"][0x8], "int")
        self.assertEqual(seen["overrides"][0x10], "Foo *")


class StructsReadBackTest(unittest.TestCase):
    """`structs` lists the structs actually installed, in offset order with their types."""

    @staticmethod
    def _modules():
        base = type("Structure", (), {})

        class Comp:
            def __init__(self, offset, name, dtype, size):
                self._o, self._n, self._dt, self._s = offset, name, dtype, size

            def getOffset(self):
                return self._o

            def getFieldName(self):
                return self._n

            def getDataType(self):
                return type("DT", (), {"getName": lambda _s, _t=self._dt: _t})()

            def getLength(self):
                return self._s

        data = types.ModuleType("ghidra.program.model.data")
        data.Structure = base
        chain = {}
        for name in ("ghidra", "ghidra.program", "ghidra.program.model"):
            chain[name] = types.ModuleType(name)
            chain[name].__path__ = []
        chain["ghidra.program.model.data"] = data
        chain["ghidra.program"].model = chain["ghidra.program.model"]
        chain["ghidra.program.model"].data = data
        chain["ghidra"].program = chain["ghidra.program"]
        return base, Comp, chain

    def test_lists_with_offsets_types_and_sizes(self):
        base, Comp, chain = self._modules()

        class Foo(base):
            def getName(self):
                return "Foo"

            def getPathName(self):
                return "/Foo"

            def getLength(self):
                return 16

            def getComponents(self):
                return [Comp(0, "count", "int", 4), Comp(8, "next", "Foo *", 8)]

        class NotAStruct:
            def getName(self):
                return "int"

        class DTM:
            def getAllDataTypes(self):
                return iter([Foo(), NotAStruct()])

        class Program:
            def getDataTypeManager(self):
                return DTM()

        with (
            mock.patch.dict(sys.modules, chain),
            mock.patch.object(session, "_entry", return_value={"program": Program()}),
        ):
            out = session.cmd_structs({"binary": "a.exe"})
        self.assertEqual(out["matched"], 1)
        s0 = out["structs"][0]
        self.assertEqual(s0["name"], "Foo")
        self.assertEqual(s0["size"], 16)
        self.assertEqual(
            [(f["offset"], f["name"], f["type"]) for f in s0["fields"]],
            [(0, "count", "int"), (8, "next", "Foo *")],
        )

    def test_query_filters_by_name(self):
        base, _Comp, chain = self._modules()

        def mkstruct(name):
            class S(base):
                def getName(self):
                    return name

                def getPathName(self):
                    return "/" + name

                def getLength(self):
                    return 0

                def getComponents(self):
                    return []

            return S()

        class DTM:
            def getAllDataTypes(self):
                return iter([mkstruct("Alpha"), mkstruct("Beta")])

        class Program:
            def getDataTypeManager(self):
                return DTM()

        with (
            mock.patch.dict(sys.modules, chain),
            mock.patch.object(session, "_entry", return_value={"program": Program()}),
        ):
            out = session.cmd_structs({"binary": "a.exe", "query": "alp"})
        self.assertEqual([s["name"] for s in out["structs"]], ["Alpha"])


if __name__ == "__main__":
    unittest.main()
