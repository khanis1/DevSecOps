import app.storage as storage

def test_scan_history_round_trip_and_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, 'DB_PATH', tmp_path / 'sentinel.db')
    storage.save_scan('payments-api', 'abc123', 'completed', [{'scanner':'semgrep','findings':[{'id':'finding-1','severity':'HIGH'}]}])
    items = storage.list_scans()
    assert len(items) == 1
    assert items[0]['project'] == 'payments-api'
    loaded = storage.get_scan(items[0]['id'])
    assert loaded['results'][0]['findings'][0]['id'] == 'finding-1'

def test_missing_scan_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, 'DB_PATH', tmp_path / 'sentinel.db')
    assert storage.get_scan(999) is None
