"""The SQLite effect store: the in-memory store's semantics, durable across restarts."""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.effect_guard import (
    UNSTORED_RESULT,
    EffectGuard,
    EffectRecord,
    EffectStatus,
    InMemoryEffectStore,
    SQLiteEffectStore,
)


def _record(call: str = "c1", key: str = "k1") -> EffectRecord:
    return EffectRecord(tool_call_id=call, tool_name="pay", idempotency_key=key)


@pytest.fixture(params=["memory", "sqlite"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Any:
    return (
        InMemoryEffectStore() if request.param == "memory" else SQLiteEffectStore(tmp_path / "e.db")
    )


class TestSameSemanticsAsInMemory:
    def test_begin_claims_once(self, store: Any) -> None:
        assert store.begin(_record(), rerun=False) is None
        held = store.begin(_record(), rerun=False)
        assert held is not None and held.status is EffectStatus.PENDING

    def test_a_committed_call_replays_its_result(self, store: Any) -> None:
        store.begin(_record(), rerun=False)
        store.finish("c1", EffectStatus.COMMITTED, {"paid": 5})
        held = store.begin(_record(), rerun=True)
        assert held is not None and held.status is EffectStatus.COMMITTED
        assert held.result == {"paid": 5}

    def test_rerun_reclaims_an_unknown_entry_with_the_same_key_only(self, store: Any) -> None:
        store.begin(_record(), rerun=False)
        store.finish("c1", EffectStatus.UNKNOWN)
        assert store.begin(_record(key="other"), rerun=True) is not None
        assert store.begin(_record(), rerun=True) is None

    def test_release_forgets(self, store: Any) -> None:
        store.begin(_record(), rerun=False)
        store.release("c1")
        assert store.begin(_record(), rerun=False) is None


class TestDurable:
    def test_a_restart_keeps_the_ledger(self, tmp_path: Path) -> None:
        first = SQLiteEffectStore(tmp_path / "e.db")
        first.begin(_record(), rerun=False)
        first.finish("c1", EffectStatus.COMMITTED, [1, 2])
        held = SQLiteEffectStore(tmp_path / "e.db").begin(_record(), rerun=True)
        assert held is not None and held.result == [1, 2]

    def test_a_result_json_cannot_hold_replays_as_already_ran(self, tmp_path: Path) -> None:
        store = SQLiteEffectStore(tmp_path / "e.db")
        store.begin(_record(), rerun=False)
        store.finish("c1", EffectStatus.COMMITTED, object())
        held = store.get("c1")
        assert held is not None and held.status is EffectStatus.COMMITTED
        assert held.result == UNSTORED_RESULT

    def test_concurrent_claims_admit_exactly_one(self, tmp_path: Path) -> None:
        path = tmp_path / "e.db"
        SQLiteEffectStore(path)
        winners: list[bool] = []
        lock = threading.Lock()

        def claim() -> None:
            got = SQLiteEffectStore(path).begin(_record(), rerun=False) is None
            with lock:
                winners.append(got)

        threads = [threading.Thread(target=claim) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert winners.count(True) == 1

    def test_store_path_builds_it_and_both_are_refused(self, tmp_path: Path) -> None:
        guard = EffectGuard(store_path=str(tmp_path / "e.db"))
        assert isinstance(guard.store, SQLiteEffectStore)
        assert guard.canonical()["store_path"].endswith("e.db")
        with pytest.raises(TypeError):
            EffectGuard(
                store=SQLiteEffectStore(tmp_path / "x.db"), store_path=str(tmp_path / "e.db")
            )

    def test_a_policy_file_can_name_it(self, tmp_path: Path) -> None:
        from agent_airlock.policy_file import load_policy_file

        path = tmp_path / "policy.toml"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(
            fd, f'schema_version = 1\n[effect_guard]\nstore_path = "{tmp_path / "e.db"}"\n'.encode()
        )
        os.close(fd)
        loaded = load_policy_file(path)
        assert isinstance(loaded.policy.effect_guard.store, SQLiteEffectStore)
