from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import stat
from sentinel.models import AuthEvent
from sentinel.storage import Store


def test_sqlite_serializes_two_store_writers_without_losing_events(tmp_path):
    database = tmp_path / "concurrent.db"
    def write_batch(worker):
        with Store(database) as store:
            for index in range(15):
                event = AuthEvent(datetime(2026, 1, 1, tzinfo=timezone.utc), "failure",
                                  f"synthetic-{worker}-{index}", "user", "192.0.2.10")
                store.add_event(event, identity=f"{worker}:{index}")
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(write_batch, ("a", "b")))
    with Store(database) as store:
        assert len(store.query_events(limit=100)) == 30


def test_new_database_is_created_with_private_file_permissions(tmp_path):
    database = tmp_path / "private.db"
    with Store(database):
        pass
    assert stat.S_IMODE(database.stat().st_mode) == 0o600
