"""Automated acceptance campaign (reduced size so it stays fast)."""
import csv
import os
import pytest
from src import campaign as C

SEEDS = list(range(8))
N = 1500


@pytest.fixture(scope="module")
def scen():
    return {r["scenario"]: r for r in C.run_scenarios(SEEDS, N)}


ATTACK_SCENARIOS = ["duplication", "replay", "tampering", "combined", "harsh"]


@pytest.mark.parametrize("name", ATTACK_SCENARIOS)
def test_every_attack_is_detected(scen, name):
    r = scen[name]
    assert r["attack_detection_rate"] == 1.0
    for k in C.ATK:
        if r[f"{k}_n"]:
            assert r[f"{k}_rate"] == 1.0, k


@pytest.mark.parametrize("name", list(C.SCENARIOS))
def test_no_false_positives_under_nominal_delay(scen, name):
    assert scen[name]["false_positives"] == 0


@pytest.mark.parametrize("name", list(C.SCENARIOS))
def test_loss_counters_always_consistent(scen, name):
    assert scen[name]["loss_mismatch_runs"] == 0


def test_every_outage_is_detected(scen):
    for name in ("outages", "combined", "harsh"):
        r = scen[name]
        assert r["outages_detected"] == r["outages"] > 0


@pytest.mark.parametrize("name", ["clean", "duplication", "replay", "reordering", "outages"])
def test_no_link_false_alarms_without_heavy_loss(scen, name):
    assert scen[name]["link_false_alarms"] == 0


def test_attack_volume_is_meaningful(scen):
    assert scen["combined"]["attack_detection_rate"] is not None
    assert sum(scen["combined"][f"{k}_n"] for k in C.ATK) > 500


# --- sweeps: the trade-offs must go the expected way -------------------------
def test_longer_freshness_limit_reduces_false_positives():
    rows = C.sweep_freshness(SEEDS, N)
    fp = [r["fp_rate"] for r in rows]
    assert fp == sorted(fp, reverse=True) and fp[0] > fp[-1] == 0
    assert all(r["attack_detection_rate"] == 1.0 for r in rows)


def test_larger_window_reduces_false_positives():
    rows = C.sweep_window(SEEDS, N)
    fp = [r["fp_rate"] for r in rows]
    assert fp == sorted(fp, reverse=True) and fp[0] > fp[-1] == 0
    assert all(r["attack_detection_rate"] == 1.0 for r in rows)


def test_higher_outage_threshold_trades_alarms_for_latency():
    rows = C.sweep_outage_threshold(SEEDS, N)
    alarms = [r["link_false_alarms"] for r in rows]
    lat = [r["detect_latency_mean"] for r in rows]
    assert alarms == sorted(alarms, reverse=True) and alarms[0] > alarms[-1]
    assert lat == sorted(lat)
    assert all(r["outages_detected"] == r["outages"] for r in rows)


def test_campaign_writes_all_outputs(tmp_path):
    C.main(outdir=str(tmp_path), n_seeds=2, n=600)
    for f in ("scenarios.csv", "sweep_freshness.csv", "sweep_window.csv",
              "sweep_outage_threshold.csv", "campaign.json",
              "sweep_freshness.png", "sweep_window.png", "sweep_outage_threshold.png"):
        assert os.path.getsize(tmp_path / f) > 0
    rows = list(csv.DictReader(open(tmp_path / "scenarios.csv")))
    assert [r["scenario"] for r in rows] == list(C.SCENARIOS)
