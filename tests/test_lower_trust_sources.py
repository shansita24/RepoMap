"""Values read back from the database or from configuration are lower-trust sources: followed into sinks, reported with capped severity."""
from repomap.core import analyze_repo


def _flows(tmp_path, body):
    root = tmp_path / "proj"
    (root / "app").mkdir(parents=True)
    (root / "app" / "jobs.py").write_text(body)
    m = analyze_repo(root, tmp_path / "c", security=True, use_cache=False)
    return m["security"]["data_flow_paths"], m["security"]["findings"]


def test_a_stored_value_spliced_into_sql_is_a_second_order_lead_capped_at_medium(tmp_path):
    flows, findings = _flows(tmp_path, (
        "import sqlite3\n\n\ndef rename(conn: sqlite3.Connection, uid):\n    cur = conn.cursor()\n"
        "    cur.execute('SELECT nickname FROM users WHERE id = ?', (uid,))\n    nick = cur.fetchone()\n"
        "    cur.execute(\"UPDATE audit SET who = '\" + nick[0] + \"'\")\n"))
    assert any(p["source_category"] == "stored-data" and p["sink_category"] == "sql-execution" for p in flows)
    f = [x for x in findings if x.get("source") == "stored-data"]
    assert f and all(x["severity"] in ("medium", "low") for x in f) and "second-order" in f[0]["reasoning"]


def test_a_config_value_reaching_a_command_is_an_operator_lead(tmp_path):
    flows, findings = _flows(tmp_path, (
        "import configparser, subprocess\n\n\ndef backup():\n    cfg = configparser.ConfigParser()\n    cfg.read('app.ini')\n"
        "    target = cfg.get('backup', 'dir')\n    subprocess.run('tar czf ' + target + ' /data', shell=True)\n"))
    f = [x for x in findings if x.get("source") == "config-value"]
    assert f and all(x["severity"] == "low" for x in f)
