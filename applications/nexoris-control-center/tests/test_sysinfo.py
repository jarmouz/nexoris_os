

def test_index_freshness_uses_update_stamp(tmp_path):
    import os
    from nexoris_cc.sysinfo import index_freshness
    stamp = tmp_path / "update-success-stamp"
    assert index_freshness(stamp) == "index refresh time unknown"
    stamp.touch()
    os.utime(stamp, (1_000_000, 1_000_000))
    assert index_freshness(stamp, now=1_000_000 + 600) == "index refreshed 10 min ago"
    assert index_freshness(stamp, now=1_000_000 + 5 * 3600) == "index refreshed 5 h ago"
    assert index_freshness(stamp, now=1_000_000 + 3 * 86400) == "index refreshed 3 days ago"
