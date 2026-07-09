import os

from src.tracing import PROJECT_NAME, tracing_status


def test_project_name_defaults_when_not_set(monkeypatch):
    monkeypatch.delenv("LANGCHAIN_PROJECT", raising=False)
    status = tracing_status()
    assert status["project"] == PROJECT_NAME


def test_tracing_disabled_when_flag_off(monkeypatch):
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "false")
    monkeypatch.setenv("LANGCHAIN_API_KEY", "fake-key")
    status = tracing_status()
    assert status["enabled"] is False
    assert status["api_key_set"] is True


def test_tracing_disabled_when_key_missing_even_if_flag_on(monkeypatch):
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "true")
    monkeypatch.delenv("LANGCHAIN_API_KEY", raising=False)
    monkeypatch.delenv("LANGSMITH_API_KEY", raising=False)
    status = tracing_status()
    assert status["enabled"] is False
    assert status["tracing_v2_flag"] is True
    assert status["api_key_set"] is False


def test_tracing_enabled_when_flag_and_key_both_set(monkeypatch):
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "true")
    monkeypatch.setenv("LANGCHAIN_API_KEY", "fake-key")
    status = tracing_status()
    assert status["enabled"] is True
