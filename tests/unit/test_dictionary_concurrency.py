"""Dictionary refresh, failure preservation, and real Windows process coordination."""

from concurrent.futures import ThreadPoolExecutor
import multiprocessing
from pathlib import Path
import sys

import pytest

from miniguard.vault import accounts as accounts_module
from miniguard.vault.accounts import AccountListStore, CustomerDictStore
from miniguard.vault.store import SecretStoreError


MODES = [False, pytest.param(True, marks=pytest.mark.skipif(
    sys.platform != "win32", reason="Windows DPAPI only"
))]
STORES = [AccountListStore, CustomerDictStore]


def _snapshot(store):
    if isinstance(store, CustomerDictStore):
        return store.list_customers()
    return store.list_accounts()


def _mutate_process(path, protected, store_type, index, barrier, results):
    """Every worker starts with the same stale snapshot before competing to write."""
    store = store_type(Path(path), protected=protected)
    barrier.wait(timeout=30)
    added = store.add("synthetic_shared")
    assert store.add(f"synthetic_added_{index}")
    assert store.remove(f"synthetic_remove_{index}")
    source = Path(path).parent / f"import_{index}.txt"
    source.write_text(
        f"synthetic_shared\nsynthetic_imported_{index}\nsynthetic_imported_{index}\n",
        encoding="utf-8",
    )
    result = store.import_utf8_file(source)
    results.put((added, result.added, result.duplicates))


def _hold_lock(path, ready):
    store = AccountListStore(Path(path))
    with store._transaction():
        ready.set()
        # The parent deliberately kills this process while it owns the OS lock.
        multiprocessing.Event().wait(60)


@pytest.mark.parametrize("protected", MODES)
@pytest.mark.parametrize("store_type", STORES)
def test_live_refresh_and_stale_mutations(tmp_path, protected, store_type):
    path = tmp_path / ("dictionary.dpapi" if protected else "dictionary.txt")
    reader = store_type(path, protected=protected)
    writer = store_type(path, protected=protected)
    assert writer.add("synthetic_first")
    assert _snapshot(reader) == ("synthetic_first",)
    assert writer.add("synthetic_second")
    assert not reader.add("synthetic_second")
    assert reader.remove("synthetic_second")
    assert _snapshot(writer) == ("synthetic_first",)
    assert writer.remove("synthetic_first")
    assert _snapshot(reader) == ()
    assert reader.add("synthetic_last")
    assert _snapshot(writer) == ("synthetic_last",)


@pytest.mark.parametrize("store_type", STORES)
def test_memory_mode_and_import_counts(tmp_path, store_type):
    store = store_type()
    other = store_type()
    assert store.add("synthetic_first")
    source = tmp_path / "import.txt"
    source.write_text("synthetic_first\nsynthetic_new\nsynthetic_new\n\n", encoding="utf-8")
    result = store.import_utf8_file(source)
    assert (result.added, result.duplicates, result.total) == (1, 2, 2)
    assert store.remove("synthetic_first")
    assert _snapshot(store) == ("synthetic_new",)
    assert _snapshot(other) == ()
    assert not store.add("  ")
    assert not store.remove("synthetic_missing")


@pytest.mark.parametrize("protected", MODES)
@pytest.mark.parametrize("operation", ["add", "remove", "import"])
def test_failed_save_preserves_cached_snapshot_and_latest_disk(
    tmp_path, monkeypatch, protected, operation
):
    path = tmp_path / ("dictionary.dpapi" if protected else "dictionary.txt")
    store = AccountListStore(path, protected=protected)
    store.add("synthetic_original")
    writer = AccountListStore(path, protected=protected)
    writer.add("synthetic_external")
    before = path.read_bytes()
    source = tmp_path / "import.txt"
    source.write_text("synthetic_imported\n", encoding="utf-8")

    def fail_replace(*args):
        raise OSError("synthetic replace failure")

    with monkeypatch.context() as patch:
        patch.setattr(accounts_module.os, "replace", fail_replace)
        with pytest.raises(OSError, match="synthetic replace failure"):
            if operation == "import":
                store.import_utf8_file(source)
            elif operation == "remove":
                store.remove("synthetic_external")
            else:
                store.add("synthetic_new")
    assert store._accounts == ["synthetic_original"]
    assert store._seen == {"synthetic_original"}
    assert path.read_bytes() == before
    assert not list(tmp_path.glob("*.tmp"))
    assert store.list_accounts() == ("synthetic_original", "synthetic_external")
    assert store.add("synthetic_recovered")  # Failure released the lock.


@pytest.mark.parametrize("protected", MODES)
def test_refresh_corruption_and_disappearance_fail_closed(tmp_path, protected):
    path = tmp_path / ("dictionary.dpapi" if protected else "dictionary.txt")
    store = AccountListStore(path, protected=protected)
    store.add("synthetic_original")
    before = path.read_bytes()
    corrupt = b"not-a-dpapi-blob" if protected else b"\xff"
    path.write_bytes(corrupt)
    error = SecretStoreError if protected else UnicodeDecodeError
    for operation in [store.list_accounts, lambda: store.add("synthetic_new"),
                      lambda: store.remove("synthetic_original")]:
        with pytest.raises(error):
            operation()
        assert store._accounts == ["synthetic_original"]
        assert path.read_bytes() == corrupt
    path.unlink()
    with pytest.raises(FileNotFoundError):
        store.list_accounts()
    with pytest.raises(FileNotFoundError):
        store.add("synthetic_new")
    assert not path.exists()
    path.write_bytes(before)
    assert store.list_accounts() == ("synthetic_original",)


def test_invalid_import_does_not_refresh_or_write(tmp_path):
    path = tmp_path / "dictionary.txt"
    store = AccountListStore(path)
    store.add("synthetic_original")
    AccountListStore(path).add("synthetic_external")
    before = path.read_bytes()
    source = tmp_path / "invalid.txt"
    source.write_bytes(b"\xff")
    with pytest.raises(UnicodeDecodeError):
        store.import_utf8_file(source)
    assert store._accounts == ["synthetic_original"]
    assert path.read_bytes() == before


@pytest.mark.parametrize("shared_instance", [False, True])
def test_threads_do_not_lose_updates(tmp_path, shared_instance):
    path = tmp_path / "dictionary.txt"
    first = AccountListStore(path)
    stores = [first if shared_instance else AccountListStore(path) for _ in range(8)]
    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(lambda pair: pair[1].add(f"synthetic_{pair[0]}"),
                                    enumerate(stores)))
    assert all(results)
    assert set(first.list_accounts()) == {f"synthetic_{i}" for i in range(8)}


@pytest.mark.skipif(sys.platform != "win32", reason="Real Windows process/file-lock test")
@pytest.mark.parametrize("protected", MODES)
@pytest.mark.parametrize("store_type", STORES)
def test_windows_processes_merge_without_lost_updates(tmp_path, protected, store_type):
    path = tmp_path / ("dictionary.dpapi" if protected else "dictionary.txt")
    live = store_type(path, protected=protected)
    for index in range(4):
        live.add(f"synthetic_remove_{index}")
    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(4)
    results = context.Queue()
    processes = [context.Process(target=_mutate_process,
                 args=(str(path), protected, store_type, i, barrier, results)) for i in range(4)]
    try:
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=45)
            assert process.exitcode == 0
        counts = [results.get(timeout=5) for _ in processes]
        assert sum(added for added, _, _ in counts) == 1
        assert all((added, duplicates) == (1, 2) for _, added, duplicates in counts)
        expected = {"synthetic_shared"} | {f"synthetic_added_{i}" for i in range(4)}
        expected |= {f"synthetic_imported_{i}" for i in range(4)}
        assert set(_snapshot(live)) == expected
        assert len(_snapshot(live)) == len(expected)
        if protected:
            assert b"synthetic_" not in path.read_bytes()
        assert not list(tmp_path.glob("*.tmp"))
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
            if process.pid is not None:
                process.join(timeout=5)
        results.close()
        results.join_thread()


@pytest.mark.skipif(sys.platform != "win32", reason="Real Windows process/file-lock test")
def test_windows_lock_is_released_when_owner_dies(tmp_path):
    path = tmp_path / "dictionary.txt"
    live = AccountListStore(path)
    live.add("synthetic_original")
    context = multiprocessing.get_context("spawn")
    ready = context.Event()
    process = context.Process(target=_hold_lock, args=(str(path), ready))
    process.start()
    try:
        assert ready.wait(timeout=20)
        # Prove the child actually holds the same lock, not merely a private lock.
        import msvcrt
        with path.with_name(path.name + ".lock").open("a+b") as handle:
            handle.seek(0)
            with pytest.raises(OSError):
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    finally:
        if process.is_alive():
            process.terminate()
        process.join(timeout=5)
    assert live.add("synthetic_after_crash")
    assert live.list_accounts() == ("synthetic_original", "synthetic_after_crash")
