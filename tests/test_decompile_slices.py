"""Cutting a long function into the part that matters.

A 3000-line function used to come back as its first `max_lines` lines plus
"/* ... truncated */", so the interesting line 2400 was simply unreachable.  These
helpers are the fix, and they are pure string work -- no Ghidra, so they run everywhere.
"""

import re
import unittest

from ghlab import session

CODE = "\n".join(f"line {n}" for n in range(1, 11))


class SliceLinesTest(unittest.TestCase):
    def test_no_range_returns_the_whole_function(self):
        self.assertEqual(session._slice_lines(CODE.splitlines(), 0, 0, 0), CODE)

    def test_a_middle_range_is_marked_on_both_sides(self):
        got = session._slice_lines(CODE.splitlines(), 4, 6, 0)
        self.assertEqual(
            got.splitlines(),
            ["/* ... 3 lines above */", "line 4", "line 5", "line 6", "/* ... 4 lines below */"],
        )

    def test_line_from_alone_runs_to_the_end(self):
        got = session._slice_lines(CODE.splitlines(), 9, 0, 0)
        self.assertEqual(got.splitlines(), ["/* ... 8 lines above */", "line 9", "line 10"])

    def test_max_lines_still_caps_a_slice(self):
        got = session._slice_lines(CODE.splitlines(), 2, 9, 3)
        self.assertEqual(
            got.splitlines(),
            ["/* ... 1 lines above */", "line 2", "line 3", "line 4", "/* ... 6 lines below */"],
        )

    def test_a_range_past_the_end_is_a_clear_error(self):
        with self.assertRaises(ValueError) as caught:
            session._slice_lines(CODE.splitlines(), 40, 0, 0)
        self.assertIn(
            "line_from=40 is past the end of the function (10 lines)", str(caught.exception)
        )

    def test_a_backwards_range_is_a_clear_error(self):
        with self.assertRaises(ValueError) as caught:
            session._slice_lines(CODE.splitlines(), 8, 3, 0)
        self.assertIn("line_to=3 is before line_from=8", str(caught.exception))


class GrepContextTest(unittest.TestCase):
    def test_without_context_a_hit_is_just_the_line(self):
        hits = session._grep_code(CODE, re.compile("line 5"))
        self.assertEqual(hits, [{"line": 5, "text": "line 5"}])

    def test_context_attaches_the_neighbours_but_not_the_hit(self):
        hits = session._grep_code(CODE, re.compile("line 5"), context=2)
        self.assertEqual([h["line"] for h in hits[0]["near"]], [3, 4, 6, 7])

    def test_context_is_clipped_at_the_edges(self):
        hits = session._grep_code(CODE, re.compile("line 1"), context=3)
        self.assertEqual([h["line"] for h in hits[0]["near"]], [2, 3, 4])

    def test_every_hit_still_carries_its_own_neighbours(self):
        hits = session._grep_code(CODE, re.compile("line 1"), context=1)
        self.assertEqual([h["line"] for h in hits], [1, 10])
        self.assertEqual([n["line"] for n in hits[1]["near"]], [9])

    def test_text_is_stripped_and_bounded(self):
        long_line = "    " + "x" * 500
        hits = session._grep_code(f"int f() {{\n{long_line}\n}}", re.compile("xxx"))
        self.assertEqual(hits[0]["text"], "x" * 300)


if __name__ == "__main__":
    unittest.main()
