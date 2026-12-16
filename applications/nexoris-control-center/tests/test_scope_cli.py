import io
import sys

from nexoris_cc import scope_cli
from nexoris_cc.db import Database


def test_check_and_filter(tmp_path, monkeypatch, capsys):
    dbfile = tmp_path / "n.db"
    monkeypatch.setenv("NEXORIS_DB", str(dbfile))
    d = Database(dbfile)
    pid = d.create_project("CLI", "pentest")
    d.add_scope(pid, "192.0.2.0/28")
    d.close()

    assert scope_cli.main(["-p", "CLI", "check", "192.0.2.3"]) == 0
    assert scope_cli.main(["-p", str(pid), "check", "192.0.2.3", "192.0.2.200"]) == 3
    out = capsys.readouterr().out
    assert "IN   192.0.2.3" in out and "OUT  192.0.2.200" in out

    monkeypatch.setattr(sys, "stdin", io.StringIO("192.0.2.1\n# comment\n10.9.9.9\n"))
    assert scope_cli.main(["-p", "CLI", "filter"]) == 0
    captured = capsys.readouterr()
    assert captured.out.strip() == "192.0.2.1"
    assert "dropped 10.9.9.9" in captured.err
