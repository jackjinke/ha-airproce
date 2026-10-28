"""Upgrade real 0.1.3 storage without importing archived code on routine runs.

Failure modes: old registry records replaced/duplicated, custom metadata or
cloud token lost, public title-case preset services/state changed, device targets
broken, native template entity references detached, and logout during shutdown.
The fixtures are captured outputs of unmodified release code, not invented HA
storage. Source tag, generation command, baseline wire traffic and native states
are embedded in each fixture. Only synthetic loopback accounts are exercised;
this does not assert real cloud login or HomeKit pairing compatibility.
"""
from __future__ import annotations

import json
from pathlib import Path
import shlex
import subprocess
import sys

import pytest

HERE = Path(__file__).resolve().parent
UUID = "sanitized-airproce-ai600-0001"
TOKEN = "synthetic-legacy-token-not-a-real-credential"
OLD_UNIQUE_IDS = {f"{UUID}-{suffix}" for suffix in ("fan", "temp", "humidity", "pm25", "pm10", "voc")}
EXPECTED_ACTIONS = {
    "manual": {"did": "60001", "mode": 1, "language": "zh-Hans"},
    "smart": {"did": "60001", "mode": 2, "language": "zh-Hans"},
    "sleep": {"did": "60001", "mode": 20, "language": "zh-Hans"},
    "percentage": {"did": "60001", "rank": 3, "language": "zh-Hans"},
    "off": {"did": "60001", "mode": 10, "language": "zh-Hans"},
}
EXPECTED_PRESETS = {"manual": "Manual", "smart": "Smart", "sleep": "Sleep",
                    "percentage": "Sleep", "off": None}


@pytest.mark.parametrize(("fixture_name", "model"), [
    ("legacy_upgrade_0_1_3.json", "AI-600"),
    ("legacy_upgrade_cv_0_1_3.json", "CV-300"),
])
def test_legacy_storage_automations_and_native_reference_survive_upgrade(tmp_path, fixture_name, model):
    fixture_path = HERE / "fixtures" / fixture_name
    captured = json.loads(fixture_path.read_text())
    baseline = captured["baseline"]
    assert captured["provenance"]["release_tag"] == "0.1.3"
    assert baseline["entry_state"] == "loaded"
    before = baseline["registry"]
    assert before["entry"]["version"] == 1
    assert before["entry"]["data"] == {"token": TOKEN}
    assert set(before["entities"]) == OLD_UNIQUE_IDS
    # Independently derived public contract, not "whatever the fixture says".
    for observed in baseline["observations"]:
        name = observed["name"]
        assert observed["error"] is None
        assert observed["actions"] == [EXPECTED_ACTIONS[name]]
        assert observed["preset"] == EXPECTED_PRESETS[name]
        assert observed["template_state"] == (EXPECTED_PRESETS[name] or "none")

    config = tmp_path / "persisted_legacy_config"
    storage = config / ".storage"
    storage.mkdir(parents=True)
    for filename, content in captured["storage"].items():
        (storage / filename).write_text(json.dumps(content, indent=2) + "\n")
    inputs_path = config / "legacy_upgrade_inputs.json"
    inputs_path.write_text(json.dumps(captured["inputs"], indent=2) + "\n")
    # Every run retains inputs, exact command, native stdout/stderr and HTTP
    # traffic/results under pytest's persistent temporary artifact directory.
    (config / "legacy_upgrade_baseline_results.json").write_text(json.dumps(baseline, indent=2) + "\n")
    command = [sys.executable, str(HERE / "legacy_upgrade_runtime.py"), "upgrade",
               "--config", str(config), "--model", model]
    (config / "legacy_upgrade_rerun.json").write_text(json.dumps({
        "command": shlex.join(command), "fixture": str(fixture_path),
        "provenance": captured["provenance"],
    }, indent=2) + "\n")
    completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    (config / "legacy_upgrade_process.json").write_text(json.dumps({
        "returncode": completed.returncode, "stdout": completed.stdout,
        "stderr": completed.stderr,
    }, indent=2) + "\n")
    assert completed.returncode == 0, f"Native runtime failed; artifacts: {config}\n{completed.stderr}"
    result = json.loads((config / "legacy_upgrade_upgrade_results.json").read_text())
    after = result["registry"]
    failures = []

    def expect(condition, message):
        if not condition:
            failures.append(message)

    expect(result["entry_state"] == "loaded", "entry did not load")
    expect(result["runtime_mode"] == "cloud", "token-only entry did not retain cloud mode")
    expect(after["entry"]["version"] == 2, "legacy entry not migrated to version 2")
    expect(after["entry"]["data"] == {"token": TOKEN, "connection_mode": "cloud"}, "token/config data changed")
    for key in ("entry_id", "minor_version", "title", "unique_id", "options"):
        expect(after["entry"][key] == before["entry"][key], f"entry {key} changed")
    expect(after["device"] == before["device"], "original device identity/user metadata changed")
    for unique_id, old_row in before["entities"].items():
        expect(after["entities"].get(unique_id) == old_row, f"original registry record changed: {unique_id}")
    expect(after["entity_record_count"] == len(after["entities"]), "duplicate AirProce unique IDs created")
    if model == "AI-600":
        expect(set(after["entities"]) == OLD_UNIQUE_IDS, "unexpected/missing original AI entities")
    # CV has an additional CO2 feature entity; it must not replace any old row.
    expect(after["entities"][f"{UUID}-pm10"]["disabled_by"] == "user", "disabled sensor re-enabled")
    expect(len(result["observations"]) == len(baseline["observations"]), "automation not executed")
    for observed in result["observations"]:
        name = observed["name"]
        expect(observed["error"] is None, f"{name}: {observed['error']}")
        expect(observed["actions"] == [EXPECTED_ACTIONS[name]], f"{name}: wire actions {observed['actions']!r}")
        expect(observed["preset"] == EXPECTED_PRESETS[name], f"{name}: public preset changed to {observed['preset']!r}")
        expect(observed["template_state"] == (EXPECTED_PRESETS[name] or "none"),
               f"{name}: native template reference changed to {observed['template_state']!r}")
        expect(observed["fan_state"] == ("off" if name == "off" else "on"), f"{name}: fan state incorrect")
    expect(not any(row["endpoint"] == "user/logout" for row in result["traffic"]), "new code logged out saved token")
    for request in result["traffic"]:
        expect(request["token"] == TOKEN, "saved token not used for cloud request")
        expect(request["platform"] == "App", "cloud request missing App protocol header")
    assert not failures, f"Upgrade regressions; artifacts: {config}\n" + "\n".join(failures)
