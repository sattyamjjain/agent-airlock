"""Every test that asserts how long something took carries ``@pytest.mark.timing``.

CI's ``test`` job runs the suite on every core of the runner (``pytest -n auto``) and then the
``timing`` tests one at a time, under coverage as before (each widens its ceiling while
coverage runs, and CI's ceilings are the coverage ones). Under four busy workers a latency assertion fails for want of
a core, not for a slow code path: ``test_meta_chain_under_2ms_p99`` and
``test_many_stream_suffixes`` did so under six local workers on 2026-12-20. A new test that
reads a clock and asserts ``<`` or ``<=`` without the mark would run among the workers, so
this test finds every such test and fails until it is marked.

The finder reads source, never runs it: a test function (or a helper in the same module or
class that it calls) calls a clock (``time.perf_counter`` and its kin, ``time.time``,
``timeit``) and the test asserts a ``<`` / ``<=`` comparison, or calls a helper that reads a
clock and asserts one itself (the shell suite's ``_assert_linear``, whose ratio check failed
under parallel workers on main on 2026-12-20). A helper reads a clock when it calls one or
calls another helper that does, however deep: ``_grows_linearly`` asserts its ratio but reads
the clock through ``_best``, and its tests ran among the workers until one failed on #815.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
CI = ROOT / ".github" / "workflows" / "ci.yml"
_CLOCKS = frozenset(
    {
        "perf_counter",
        "perf_counter_ns",
        "monotonic",
        "monotonic_ns",
        "process_time",
        "timeit",
        "repeat",
    }
)
_Function = ast.FunctionDef | ast.AsyncFunctionDef


def _reads_a_clock(node: ast.AST) -> bool:
    for call in ast.walk(node):
        if not isinstance(call, ast.Call):
            continue
        func = call.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in _CLOCKS:
            return True
        if (
            name == "time"
            and isinstance(func, ast.Attribute)
            and getattr(func.value, "id", "") == "time"
        ):
            return True
    return False


def _asserts_less_than(node: ast.AST) -> bool:
    for stmt in ast.walk(node):
        if isinstance(stmt, ast.Assert):
            for part in ast.walk(stmt.test):
                if isinstance(part, ast.Compare) and any(
                    isinstance(op, ast.Lt | ast.LtE) for op in part.ops
                ):
                    return True
    return False


def _calls_one_of(node: ast.AST, names: set[str]) -> bool:
    for call in ast.walk(node):
        if isinstance(call, ast.Call):
            func = call.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name in names:
                return True
    return False


def _clock_readers(helpers: list[ast.FunctionDef | ast.AsyncFunctionDef]) -> set[str]:
    """Names of the helpers that read a clock, themselves or through other helpers here."""
    reading = {node.name for node in helpers if _reads_a_clock(node)}
    while True:
        more = {
            node.name
            for node in helpers
            if node.name not in reading and _calls_one_of(node, reading)
        }
        if not more:
            return reading
        reading |= more


def _marked_timing(decorators: list[ast.expr]) -> bool:
    return any("mark.timing" in ast.unparse(decorator) for decorator in decorators)


def _module_marked(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "pytestmark" for target in node.targets
        ):
            return "mark.timing" in ast.unparse(node.value)
    return False


def unmarked_timing_tests(root: Path = TESTS) -> list[str]:
    """Node ids of clock-asserting tests that carry no ``timing`` mark."""
    found: list[str] = []
    for path in sorted(root.rglob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if _module_marked(tree):
            continue
        module_helpers = [node for node in tree.body if isinstance(node, _Function)]
        scopes: list[tuple[str, list[ast.stmt], bool]] = [("", tree.body, False)]
        scopes += [
            (f"{node.name}::", node.body, _marked_timing(node.decorator_list))
            for node in tree.body
            if isinstance(node, ast.ClassDef)
        ]
        for prefix, body, class_marked in scopes:
            helpers = module_helpers + [
                node
                for node in body
                if isinstance(node, _Function) and not node.name.startswith("test")
            ]
            local = _clock_readers(helpers)
            local_asserting = {
                node.name for node in helpers if node.name in local and _asserts_less_than(node)
            }
            for node in body:
                if not isinstance(node, _Function) or not node.name.startswith("test"):
                    continue
                if class_marked or _marked_timing(node.decorator_list):
                    continue
                times = _reads_a_clock(node) or _calls_one_of(node, local)
                bounded = _asserts_less_than(node) or _calls_one_of(node, local_asserting)
                if times and bounded:
                    found.append(f"{path.relative_to(root.parent)}::{prefix}{node.name}")
    return found


class TestTimingTestsAreMarked:
    def test_every_clock_asserting_test_is_marked(self) -> None:
        unmarked = unmarked_timing_tests()
        assert unmarked == [], (
            "these tests assert how long something took but carry no @pytest.mark.timing, "
            "so CI would run them among parallel workers: " + ", ".join(unmarked)
        )

    def test_the_finder_finds_an_unmarked_one(self, tmp_path: Path) -> None:
        (tmp_path / "test_fake.py").write_text(
            "import time\n\n"
            "def _timed():\n    return time.perf_counter()\n\n"
            "class TestA:\n"
            "    def test_direct(self):\n"
            "        start = time.perf_counter()\n        assert time.perf_counter() - start < 1\n"
            "    def test_through_a_helper(self):\n        assert _timed() <= 10**9\n"
            "    def test_no_clock(self):\n        assert 1 < 2\n"
            "    def test_no_bound(self):\n        assert time.monotonic() > 0\n",
            encoding="utf-8",
        )
        found = unmarked_timing_tests(tmp_path)
        assert [entry.split("::", 1)[1] for entry in found] == [
            "TestA::test_direct",
            "TestA::test_through_a_helper",
        ]

    def test_the_finder_finds_a_bound_inside_the_helper(self, tmp_path: Path) -> None:
        # The shell suite's linearity tests call `_assert_linear(...)`, which times the
        # policy and asserts the ratio itself: the test body has no `<` of its own.
        (tmp_path / "test_fake.py").write_text(
            "import time\n\n"
            "def _assert_fast(fn):\n"
            "    start = time.perf_counter()\n    fn()\n"
            "    assert time.perf_counter() - start < 1\n\n"
            "def _timed():\n    return time.perf_counter()\n\n"
            "class TestA:\n"
            "    def _assert_quick(self, fn):\n"
            "        start = time.perf_counter()\n        fn()\n"
            "        assert time.perf_counter() - start <= 1\n"
            "    def test_module_helper(self):\n        _assert_fast(print)\n"
            "    def test_class_helper(self):\n        self._assert_quick(print)\n"
            "    def test_clock_without_a_bound(self):\n        assert _timed() > 0\n",
            encoding="utf-8",
        )
        found = unmarked_timing_tests(tmp_path)
        assert [entry.split("::", 1)[1] for entry in found] == [
            "TestA::test_module_helper",
            "TestA::test_class_helper",
        ]

    def test_the_finder_follows_a_helper_of_a_helper(self, tmp_path: Path) -> None:
        # `_grows_linearly` in tests/test_host_client_readings_1_3_8.py asserts the ratio but
        # reads the clock through `_best`: the test ran among the parallel workers and failed
        # on #815's 3.11 run (0.27 s against 2.23 s, a ceiling of 8x).
        (tmp_path / "test_fake.py").write_text(
            "import time\n\n"
            "def _best(fn):\n"
            "    start = time.perf_counter()\n    fn()\n    return time.perf_counter() - start\n\n"
            "def _grows(fn):\n    assert _best(fn) < 8 * _best(fn)\n\n"
            "def _ping(n):\n    return _pong(n - 1) if n else 0\n\n"
            "def _pong(n):\n    return _ping(n - 1) if n else 0\n\n"
            "class TestA:\n"
            "    def _twice(self, fn):\n        return _best(fn) + _best(fn)\n"
            "    def test_ratio(self):\n        _grows(print)\n"
            "    def test_bounded_here(self):\n        assert self._twice(print) < 1\n"
            "    def test_clock_without_a_bound(self):\n        assert self._twice(print) > 0\n"
            "    def test_helpers_with_no_clock(self):\n        assert _ping(3) < 1\n",
            encoding="utf-8",
        )
        found = unmarked_timing_tests(tmp_path)
        assert [entry.split("::", 1)[1] for entry in found] == [
            "TestA::test_ratio",
            "TestA::test_bounded_here",
        ]

    def test_a_mark_on_the_test_or_its_class_counts(self, tmp_path: Path) -> None:
        (tmp_path / "test_fake.py").write_text(
            "import time\nimport pytest\n\n"
            "@pytest.mark.timing\nclass TestA:\n"
            "    def test_one(self):\n        assert time.perf_counter() < 10**9\n\n"
            "class TestB:\n    @pytest.mark.timing\n"
            "    def test_two(self):\n        assert time.perf_counter() < 10**9\n",
            encoding="utf-8",
        )
        assert unmarked_timing_tests(tmp_path) == []


class TestCIRunsThemApart:
    def _steps(self) -> str:
        return CI.read_text(encoding="utf-8")

    def test_the_parallel_run_leaves_them_out(self) -> None:
        parallel = re.search(r"pytest tests/ -n auto -m \"([^\"]+)\"", self._steps())
        assert parallel is not None, "ci.yml's test job no longer runs pytest -n auto"
        assert "not timing" in parallel.group(1)
        assert "not docker" in parallel.group(1)

    def test_they_run_one_at_a_time(self) -> None:
        serial = re.search(r"pytest tests/ -m \"([^\"]+)\"([^\n]*)", self._steps())
        assert serial is not None, "ci.yml no longer runs the timing tests on their own"
        assert serial.group(1) == "timing and not docker"
        assert "-n " not in serial.group(2)

    def test_they_run_under_coverage_with_no_floor(self) -> None:
        # Each widens its ceiling while coverage runs (tests/_coverage_state.py): the tight
        # ceilings are for a local run, and CI's are the coverage ones. Run without coverage
        # on a CI runner, 3.15 measured 1.007 ms against 1.0 and 2.71 ms against 2.0. The
        # floor belongs to the full run: 236 tests alone cover a fraction of the package.
        serial = re.search(r"pytest tests/ -m \"([^\"]+)\"([^\n]*)", self._steps())
        assert serial is not None, "ci.yml no longer runs the timing tests on their own"
        options = serial.group(2).split()
        assert "--cov=agent_airlock" in options
        assert "--no-cov" not in options
        assert "--cov-fail-under=0" in options
