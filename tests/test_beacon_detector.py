import json
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from beacon_detector import (  # noqa: E402
    Conn,
    load,
    main,
    parse_csv,
    parse_zeek_json,
    parse_zeek_tsv,
    score_pairs,
)

SAMPLE_LOG = ROOT / "tests" / "sample_conn.log"


def make_beacon(n=60, interval=30, jitter=0.1, start=1_700_000_000):
    random.seed(1)
    ts, out = start, []
    for _ in range(n):
        ts += interval * (1 + random.uniform(-jitter, jitter))
        out.append(Conn(ts, "10.10.20.20", "10.10.10.10", 443, 512))
    return out


def make_noise(n=60, start=1_700_000_000):
    random.seed(2)
    ts, out = start, []
    for _ in range(n):
        ts += random.expovariate(1 / 30)
        out.append(Conn(ts, "10.10.20.20", "10.10.20.30", 80, random.randint(200, 50_000)))
    return out


def test_beacon_scores_high():
    r = score_pairs(make_beacon())[0]
    assert r.score >= 0.8 and 27 <= r.median_interval_s <= 33


def test_random_traffic_scores_low():
    r = score_pairs(make_noise())[0]
    assert r.score < 0.6


def test_min_conns_filter():
    assert score_pairs(make_beacon(n=5), min_conns=10) == []


def test_parse_zeek_tsv():
    lines = [
        "#separator \\x09\n",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\n",
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\n",
        "1700000000.5\tC1\t10.10.20.20\t50000\t10.10.10.10\t443\ttcp\t512\n",
    ]
    conns = list(parse_zeek_tsv(lines))
    assert conns == [Conn(1700000000.5, "10.10.20.20", "10.10.10.10", 443, 512)]


def test_parse_zeek_json():
    lines = [
        json.dumps({
            "ts": 1700000000.5,
            "id.orig_h": "10.10.20.20",
            "id.resp_h": "10.10.10.10",
            "id.resp_p": 443,
            "orig_bytes": 512,
        }) + "\n",
        "\n",
    ]
    conns = list(parse_zeek_json(lines))
    assert conns == [Conn(1700000000.5, "10.10.20.20", "10.10.10.10", 443, 512)]


def test_parse_csv():
    lines = ["ts,src,dst,dport,bytes\n", "1700000000.5,10.10.20.20,10.10.10.10,443,512\n"]
    conns = list(parse_csv(lines))
    assert conns == [Conn(1700000000.5, "10.10.20.20", "10.10.10.10", 443, 512)]


def test_load_sample_log_finds_simulated_beacon():
    conns = load(SAMPLE_LOG)
    assert len(conns) == 160
    top = score_pairs(conns)[0]
    assert (top.src, top.dst, top.dport) == ("10.10.20.20", "10.10.10.10", 443)
    assert top.connections == 80
    assert top.score >= 0.8
    assert 50 <= top.median_interval_s <= 65


def test_cli_json_output_flags_sample_beacon(capsys):
    assert main([str(SAMPLE_LOG), "--json"]) == 1
    flagged = json.loads(capsys.readouterr().out)
    assert len(flagged) == 1
    assert flagged[0]["dst"] == "10.10.10.10"
    assert flagged[0]["dport"] == 443
    assert flagged[0]["score"] >= 0.8


def test_cli_allowlist_suppresses_known_destination(capsys):
    assert main([str(SAMPLE_LOG), "--allow", "10.10.10.10"]) == 0
    assert "No beaconing found" in capsys.readouterr().out


def test_cli_clean_csv_returns_zero(tmp_path, capsys):
    csv_path = tmp_path / "conn.csv"
    rows = ["ts,src,dst,dport,bytes"]
    rows += [f"{1700000000 + i * 60},10.10.20.20,10.10.20.30,80,{i * 100}" for i in range(5)]
    csv_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert main([str(csv_path)]) == 0
    assert "No beaconing found (5 connections analysed)." in capsys.readouterr().out
