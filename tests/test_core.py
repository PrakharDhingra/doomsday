import server
from decision import decide, spread
from evaluate import evaluate
from graph_logic import MultiverseGraph
from sensors import FileWatcher


def test_isolation_keeps_other_warnings():
    graph = MultiverseGraph.from_state(
        {"a": "a", "b": "b"}, [], suspicious={"a"}, isolated={"b"}
    )
    assert graph.G.nodes["a"]["color"].value == "YELLOW"


def test_incident_escalates_when_score_rises():
    server.device("x")
    server.agents["x"] = None  # only agent devices can be isolated
    server.raise_alert("x", 45, ["same cause"])
    server.raise_alert("x", 100, ["same cause"])
    assert server.devices["x"]["decision"]["action"] == "isolate"


def test_no_isolation_without_agent():
    assert decide(100, 1, 1, False, ["x"])["action"] == "investigate"


def test_spread_skips_isolated_devices():
    risk, _ = spread(["a", "b"], {("a", "b"): "traffic"}, ["a"], {"b"})
    assert risk == {}


def test_lingering_flag_is_not_a_false_alarm():
    rows = [(0, "a", "flood", 1), (2, "a", None, 1), (4, "a", None, 0)]
    assert evaluate(rows)[2] == 0


def test_file_watcher_counts_changes(tmp_path):
    watcher = FileWatcher(str(tmp_path))
    (tmp_path / "a.txt").write_text("x")
    assert watcher.changes() == 1
    (tmp_path / "a.txt").unlink()
    assert watcher.changes() == 1


def test_file_alert_is_not_repeated_for_each_new_count():
    server.device("y")
    message = {
        "metrics": dict.fromkeys(server.FEATURES, 1),
        "peers": [],
        "isolated": True,
        "attack": None,
        "processes": {},
        "file_changes": 40,
    }
    server.apply_sample("y", message)
    server.apply_sample("y", {**message, "file_changes": 55})
    assert len(server.devices["y"]["types"]) == 1


def test_unknown_process_requires_consecutive_samples():
    assert server.update_unknown_processes({}, ["new.exe"], []) == {"new.exe": 1}
    assert server.update_unknown_processes({"new.exe": 1}, ["new.exe"], []) == {
        "new.exe": 2
    }
    # Missing from the next sample resets the consecutive counter.
    assert server.update_unknown_processes({"new.exe": 2}, ["normal.exe"], []) == {
        "normal.exe": 1
    }


def test_sample_rejects_non_finite_telemetry():
    message = {
        "metrics": {
            "packets_per_s": float("nan"),
            "bytes_out_per_s": 10,
            "connections": 2,
        },
        "peers": [],
        "processes": {},
    }
    try:
        server.apply_sample("test-invalid", message)
    except ValueError as error:
        assert "finite" in str(error)
    else:
        raise AssertionError("non-finite telemetry should be rejected")


def test_sample_accepts_missing_optional_isolated_flag():
    # No active network means the sample is validated but not trained/scored.
    old_network = server.net_info["network"]
    server.net_info["network"] = None
    try:
        message = {
            "metrics": {
                "packets_per_s": 10,
                "bytes_out_per_s": 20,
                "connections": 1,
            },
            "peers": [],
            "processes": {},
        }
        server.apply_sample("test-agent", message)
        assert server.devices["test-agent"]["isolated"] is False
    finally:
        server.net_info["network"] = old_network


def test_anomaly_detector_rejects_invalid_min_std():
    from anomaly_detector import AnomalyDetector

    baseline = [
        {"packets_per_s": i + 1, "bytes_out_per_s": 100 + i, "connections": i + 2}
        for i in range(12)
    ]
    try:
        AnomalyDetector(
            baseline,
            features=("packets_per_s", "bytes_out_per_s", "connections"),
            min_std={"packets_per_s": float("nan")},
        )
    except ValueError as error:
        assert "finite" in str(error)
    else:
        raise AssertionError("non-finite min_std should be rejected")


def test_anomaly_detector_rejects_feature_string():
    from anomaly_detector import AnomalyDetector

    baseline = [{"packets_per_s": i + 1} for i in range(12)]
    try:
        AnomalyDetector(baseline, features="packets_per_s")
    except ValueError as error:
        assert "iterable" in str(error)
    else:
        raise AssertionError("feature string should be rejected")


def test_proxy_arp_addresses_are_not_counted_as_devices():
    from scanner import drop_proxy_arp

    hosts = {f"10.0.0.{i}": "aa" for i in range(1, 20)} | {"10.0.0.50": "bb"}
    assert set(drop_proxy_arp(hosts, "10.0.0.1")) == {"10.0.0.1", "10.0.0.50"}
