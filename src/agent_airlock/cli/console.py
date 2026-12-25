"""``airlock console`` — first-class interactive policy-rehearsal TUI (v0.6.0+).

Three-pane Textual app:

* Left:    live verdict stream (newest at the top).
* Top-right: active preset chain (toggleable).
* Bottom-right: how many verdicts are buffered (the last 50). Re-evaluating
   them against an edited preset chain is not implemented.

Textual is gated behind the ``airlock[console]`` extra so the base
install stays lean. Direct invocation without the extra prints a
clear ``pip install agent-airlock[console]`` hint.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

INSTALL_HINT = (
    "airlock console requires Textual. Install with:\n    pip install 'agent-airlock[console]'\n"
)


@dataclass
class VerdictEntry:
    ts: str
    guard: str
    verdict: str
    tool_name: str
    detail: str = ""


@dataclass
class ConsoleState:
    """In-process state shared between the live stream and replay panes."""

    audit_log_path: Path | None = None
    active_presets: list[str] = field(default_factory=list)
    last_verdicts: deque[VerdictEntry] = field(default_factory=lambda: deque(maxlen=50))
    unreadable_lines: int = 0
    _offset: int = field(default=0, repr=False)
    _file_id: tuple[int, int] | None = field(default=None, repr=False)

    def ingest_jsonl(self) -> int:
        """Read the audit-log lines written since the last call; return how many were added.

        Reads the records ``AuditLogger`` writes (``timestamp``, ``blocked``,
        ``block_reason``, ``policy_layer``, ``rule_id``); until 0.12.1 this looked for
        ``ts`` / ``guard`` / ``verdict`` / ``detail``, keys no audit record carries, so
        every call showed as ``allow`` with no guard, and each call re-read the whole
        file, repeating every entry. The older keys are still read when present.
        """
        if self.audit_log_path is None or not self.audit_log_path.exists():
            return 0
        info = self.audit_log_path.stat()
        file_id = (info.st_dev, info.st_ino)
        if file_id != self._file_id or info.st_size < self._offset:
            self._offset = 0  # a new file (rotated or replaced) or a truncated one
            self._file_id = file_id
        added = 0
        with self.audit_log_path.open("rb") as f:
            if self._offset:
                # The byte before the offset must end a line; if not, the file was rewritten
                # in place since the last read, so start over rather than read mid-line.
                f.seek(self._offset - 1)
                if f.read(1) != b"\n":
                    self._offset = 0
            f.seek(self._offset)
            for raw in f:
                complete = raw.endswith(b"\n")
                try:
                    line = raw.decode("utf-8").strip()
                    obj = json.loads(line) if line and not line.startswith("#") else None
                except (UnicodeDecodeError, json.JSONDecodeError):
                    if not complete:
                        break  # a line still being written: read it next time
                    self.unreadable_lines += 1  # counted and shown, never silently dropped
                    self._offset += len(raw)
                    continue
                self._offset += len(raw)
                if obj is None:
                    continue
                if isinstance(obj, dict):
                    self.last_verdicts.append(_entry_from_record(obj))
                    added += 1
                else:
                    self.unreadable_lines += 1
        return added

    def toggle_preset(self, preset_id: str) -> bool:
        """Toggle a preset in/out of the active chain.

        Returns ``True`` if the preset is active after the toggle.
        """
        if preset_id in self.active_presets:
            self.active_presets.remove(preset_id)
            return False
        self.active_presets.append(preset_id)
        return True

    def snapshot(self) -> dict[str, Any]:
        return {
            "unreadable_lines": self.unreadable_lines,
            "active_presets": list(self.active_presets),
            "verdicts": [asdict(v) for v in self.last_verdicts],
        }


def _entry_from_record(obj: dict[str, Any]) -> VerdictEntry:
    """Map one audit record (or a pre-0.12.1 console line) to a verdict row."""
    if "verdict" in obj and "blocked" not in obj:
        verdict = str(obj["verdict"])
    elif obj.get("blocked"):
        verdict = "block"
    elif obj.get("shadow_refusals"):
        verdict = "warn"
    else:
        verdict = "allow"
    guard = obj.get("policy_layer") or obj.get("rule_id") or obj.get("guard") or ""
    detail = obj.get("block_reason") or obj.get("error") or obj.get("detail") or ""
    if obj.get("honeypot"):
        detail = f"{detail} (honeypot answered)".strip()
    return VerdictEntry(
        ts=str(obj.get("timestamp") or obj.get("ts") or _now_iso()),
        guard=str(guard),
        verdict=verdict,
        tool_name=str(obj.get("tool_name", "")),
        detail=str(detail),
    )


def _now_iso() -> str:
    return datetime.now(tz=UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Optional Textual app — loaded lazily so a missing extra does not break the
# rest of the CLI.
# ---------------------------------------------------------------------------


def _import_textual_or_hint() -> Any:
    try:
        from textual.app import App  # type: ignore[import-not-found]

        return App
    except ImportError:
        print(INSTALL_HINT, file=sys.stderr)
        return None


def _build_app(state: ConsoleState) -> Any:
    """Build (but do not run) the Textual app. Lazy import inside."""
    App = _import_textual_or_hint()
    if App is None:
        return None
    from textual.containers import Horizontal, Vertical  # type: ignore[import-not-found]
    from textual.widgets import Footer, Header, Static  # type: ignore[import-not-found]

    class AirlockConsole(App):  # type: ignore[misc, valid-type]
        BINDINGS = [
            ("q", "quit", "Quit"),
            ("r", "refresh", "Refresh"),
        ]

        def compose(self):  # type: ignore[no-untyped-def]
            yield Header()
            with Horizontal():
                yield Static(self._render_verdicts(), id="verdicts")
                with Vertical():
                    yield Static(self._render_presets(), id="presets")
                    yield Static(self._render_replay(), id="replay")
            yield Footer()

        def _render_verdicts(self) -> str:
            lines = ["Live verdicts:"]
            for v in list(state.last_verdicts)[-25:]:
                lines.append(f"  [{v.verdict:5}] {v.guard:20} {v.tool_name}")
            return "\n".join(lines)

        def _render_presets(self) -> str:
            if not state.active_presets:
                return "Active presets: (none)"
            return "Active presets:\n" + "\n".join(f"  • {p}" for p in state.active_presets)

        def _render_replay(self) -> str:
            text = f"Replay buffer: {len(state.last_verdicts)} entries"
            if state.unreadable_lines:
                text += f"\nUnreadable log lines skipped: {state.unreadable_lines}"
            return text

        def action_refresh(self) -> None:
            state.ingest_jsonl()
            self.refresh()

    return AirlockConsole()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="airlock console", description="airlock console")
    parser.add_argument(
        "--audit-log",
        default=None,
        help="path to a JSON-Lines audit log to stream verdicts from",
    )
    parser.add_argument(
        "--no-tui",
        action="store_true",
        help="emit a single JSON snapshot to stdout (CI-friendly)",
    )
    args = parser.parse_args(argv)

    if args.audit_log and not Path(args.audit_log).is_file():
        # Until 0.12.1 a missing log showed an empty console with no message.
        print(f"airlock console: no audit log at {args.audit_log}", file=sys.stderr)
        return 2
    state = ConsoleState(
        audit_log_path=Path(args.audit_log) if args.audit_log else None,
    )
    state.ingest_jsonl()

    if args.no_tui:
        print(json.dumps(state.snapshot(), indent=2, sort_keys=True))
        return 0

    app = _build_app(state)
    if app is None:
        return 2
    app.run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["ConsoleState", "INSTALL_HINT", "VerdictEntry", "main"]
