from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_flow_collector_compose_uses_module_entrypoint_and_runtime_healthcheck():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert 'command: ["python", "-m", "scripts.flow_collector"]' in compose
    assert "set -a && . /app/data/.runtime.env && set +a && python -m scripts.flow_collector_health" in compose
    assert "${KAYA_UPLOAD_DIR:-./uploads}:/app/uploads" in compose


def test_default_compose_includes_flow_collector_without_a_profile():
    import yaml

    document = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = document["services"]
    assert {"kaya", "flow-collector", "secure-send-gateway", "guacd", "postgres-secret-init", "postgres"}.issubset(services)
    assert "profiles" not in services["flow-collector"]
    assert "KAYA_VERSION:?KAYA_VERSION must be set to a stable Kaya release tag" in services["flow-collector"]["image"]
    assert "KAYA_FLOW_COLLECTOR_ENABLED" in services["flow-collector"]["environment"]
    assert "container_name" not in services["flow-collector"]
    assert services["flow-collector"]["depends_on"]["kaya"]["condition"] == "service_healthy"
    assert services["flow-collector"]["depends_on"]["postgres"]["condition"] == "service_healthy"
