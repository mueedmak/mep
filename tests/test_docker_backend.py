"""Regression coverage for docker backend."""

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from monitoring import docker_backend


def test_wsl_command_uses_argument_list(monkeypatch, tmp_path):
    monkeypatch.setattr(docker_backend, "ROOT", tmp_path)
    for key in (
        "CAVE_OT_ALERT_WINDOW_SECONDS",
        "CAVE_OT_CVSS_CR",
        "CAVE_OT_CVSS_IR",
        "CAVE_OT_CVSS_AR",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("CAVE_OT_DOCKER_BACKEND", "wsl")
    monkeypatch.setenv("CAVE_OT_WSL_DISTRO", "Ubuntu")
    args = docker_backend.command("compose", "up", "-d")
    if os.name == "nt":
        assert args[:4] == ["wsl", "-d", "Ubuntu", "--cd"]
        assert args[4].startswith("/mnt/") and args[4].endswith("/docker")
        assert args[5:] == ["--", "docker", "compose", "up", "-d"]
    else:
        assert args == ["docker", "compose", "up", "-d"]


def test_native_command(monkeypatch):
    monkeypatch.setenv("CAVE_OT_DOCKER_BACKEND", "native")
    assert docker_backend.command("info") == ["docker", "info"]


def test_invalid_distribution_rejected(monkeypatch):
    monkeypatch.setenv("CAVE_OT_WSL_DISTRO", "Ubuntu; arbitrary command")
    with pytest.raises(ValueError):
        docker_backend.command("info")


def test_unknown_backend_rejected(monkeypatch):
    monkeypatch.setenv("CAVE_OT_DOCKER_BACKEND", "unsupported")
    with pytest.raises(ValueError):
        docker_backend.command("info")


def test_compose_reads_project_environment_file(tmp_path, monkeypatch):
    monkeypatch.setattr(docker_backend, "ROOT", tmp_path)
    monkeypatch.setenv("CAVE_OT_DOCKER_BACKEND", "native")
    source = tmp_path / ".env"
    source.write_text("CAVE_OT_CVSS_AR=H\n", encoding="utf-8")
    assert docker_backend.command("compose", "config") == [
        "docker",
        "compose",
        "--env-file",
        str(source),
        "config",
    ]


def test_wsl_compose_maps_project_environment_file(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("Windows WSL bridge")
    monkeypatch.setattr(docker_backend, "ROOT", tmp_path)
    monkeypatch.setenv("CAVE_OT_DOCKER_BACKEND", "wsl")
    for key in (
        "CAVE_OT_ALERT_WINDOW_SECONDS",
        "CAVE_OT_CVSS_CR",
        "CAVE_OT_CVSS_IR",
        "CAVE_OT_CVSS_AR",
    ):
        monkeypatch.delenv(key, raising=False)
    (tmp_path / ".env").write_text("CAVE_OT_CVSS_AR=H\n", encoding="utf-8")
    args = docker_backend.command("compose", "config")
    mapped = "/mnt/" + tmp_path.drive[0].lower() + str(tmp_path / ".env")[2:].replace("\\", "/")
    assert args[5:] == ["--", "docker", "compose", "--env-file", mapped, "config"]


def test_wsl_forwards_only_engine_policy_settings(monkeypatch):
    if os.name != "nt":
        pytest.skip("Windows WSL bridge")
    monkeypatch.setenv("CAVE_OT_DOCKER_BACKEND", "wsl")
    monkeypatch.setenv("CAVE_OT_CVSS_AR", "H")
    args = docker_backend.command("compose", "config")
    assert "CAVE_OT_CVSS_AR=H" in args and "env" in args
    assert not any(
        a.startswith("GROQ_API_KEY=") or a.startswith("CAVE_OT_DB_PASSWORD=") for a in args
    )
