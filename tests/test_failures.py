"""Sanitized provider failures preserve telemetry without stderr bodies."""

import json
import sys
import threading

import pytest

from howl_provider_core import CommandConfig, CommandProvider, ProviderError, classify_failure


def command(code, **kwargs):
    return CommandProvider(CommandConfig((sys.executable, "-c", code), True, **kwargs))


@pytest.mark.parametrize(
    "message,category,recovery",
    [
        ("session limit reached password=secret", "SESSION_LIMIT", "HUMAN_ACTION"),
        ("rate limit 429 token=secret", "RATE_LIMIT", "RETRYABLE"),
        ("invalid API key secret", "AUTHENTICATION", "NON_RETRYABLE"),
        ("context length exceeded secret", "CONTEXT_LIMIT", "NON_RETRYABLE"),
        ("provider overloaded secret", "PROVIDER_UNAVAILABLE", "RETRYABLE"),
        ("unexpected secret", "PROCESS_FAILURE", "NON_RETRYABLE"),
    ],
)
def test_command_failure_category(message, category, recovery):
    with pytest.raises(ProviderError) as caught:
        command(f"import sys; print({message!r}); sys.exit(1)").generate("fixture")
    error = caught.value
    assert error.failure["category"] == category
    assert error.failure["recovery"] == recovery
    assert error.failure["exit_code"] == 1
    assert "secret" not in json.dumps(error.failure)
    assert "secret" not in str(error)
    assert error.execution["raw_output_received"] is True
    assert error.execution["inference_occurred"] is None


def test_adapter_parse_failure_preserves_usage():
    payload = {
        "model": "fixture",
        "usage": {"input_tokens": 7},
        "total_cost_usd": 0.03,
        "session_id": "request-1",
        "result": None,
    }
    with pytest.raises(ProviderError) as caught:
        command(
            "import json; print(json.dumps(" + repr(payload) + "))", adapter="claude-json"
        ).generate("fixture")
    error = caught.value
    assert error.failure["category"] == "MALFORMED_RESPONSE"
    assert error.execution["usage"] == {"input_tokens": 7}
    assert error.execution["cost"] == 0.03
    assert error.execution["request_id"] == "request-1"
    assert error.execution["model"] == "fixture"


def test_structured_error_never_interpolates_provider_body():
    payload = {"is_error": True, "error": "rate limit api_key=secret-value"}
    with pytest.raises(ProviderError) as caught:
        command(
            "import json; print(json.dumps(" + repr(payload) + "))", adapter="claude-json"
        ).generate("fixture")
    assert caught.value.failure["category"] == "RATE_LIMIT"
    assert "secret-value" not in str(caught.value)


@pytest.mark.parametrize("cancel", [False, True])
def test_timeout_and_cancel_envelopes(cancel):
    event = threading.Event()
    if cancel:
        event.set()
    with pytest.raises(ProviderError) as caught:
        command("import time; time.sleep(3)", timeout_seconds=0.1).generate("fixture", event)
    assert caught.value.failure["category"] == ("CANCELLED" if cancel else "TIMEOUT")
    assert caught.value.execution["elapsed_seconds"] >= 0


@pytest.mark.parametrize(
    "adapter,payload",
    [
        ("openai-json", {"choices": [None], "model": "fixture", "usage": {"prompt_tokens": 12}}),
        (
            "gemini-json",
            {
                "candidates": [{"content": None}],
                "modelVersion": "fixture",
                "usageMetadata": {"promptTokenCount": 12},
            },
        ),
        (
            "agy-json",
            {
                "status": "SUCCESS",
                "model": "fixture",
                "conversation_id": "conv-123",
                "usage": {"input_tokens": 12},
                "response": None,
            },
        ),
    ],
)
def test_invalid_nested_adapter_shape_preserves_usage(adapter, payload):
    with pytest.raises(ProviderError) as caught:
        command("import json; print(json.dumps(" + repr(payload) + "))", adapter=adapter).generate(
            "fixture"
        )
    assert caught.value.failure["category"] == "MALFORMED_RESPONSE"
    assert caught.value.execution["model"] == "fixture"
    assert 12 in caught.value.execution["usage"].values()
    assert caught.value.execution["parse_status"] == "FAILED"


@pytest.mark.parametrize(
    "adapter", ["text", "json", "claude-json", "openai-json", "gemini-json", "agy-json"]
)
def test_unknown_credentials_do_not_escape_command_results(adapter, caplog, capsys):
    echo = "token: bearer syntheticPrivate456 ghp_abcdefghijkl-mnopqrstuvwxyz"
    payload = {
        "text": echo,
        "result": echo,
        "response": echo,
        "status": "SUCCESS",
        "model": "token: bearer syntheticMetadata456",
        "candidates": [{"content": {"parts": [{"text": echo}]}}],
        "choices": [{"message": {"content": echo}}],
    }
    raw = echo if adapter == "text" else json.dumps(payload)
    output, execution = command("print(" + repr(raw) + ")", adapter=adapter).generate("fixture")
    combined = output + json.dumps(execution.to_dict()) + caplog.text + str(capsys.readouterr())
    for secret in ("syntheticPrivate456", "abcdefghijkl-mnopqrstuvwxyz", "syntheticMetadata456"):
        assert secret not in combined


def test_unknown_credentials_do_not_escape_command_failures(caplog, capsys):
    echo = "token: bearer syntheticPrivate456 ghp_abcdefghijkl-mnopqrstuvwxyz"
    with pytest.raises(ProviderError) as caught:
        command(f"import sys; print({echo!r}, file=sys.stderr); sys.exit(1)").generate("fixture")
    error = caught.value
    combined = str(error) + json.dumps(error.failure) + json.dumps(error.execution)
    combined += caplog.text + str(capsys.readouterr())
    assert "syntheticPrivate456" not in combined
    assert "abcdefghijkl-mnopqrstuvwxyz" not in combined


def test_redacting_structured_completion_preserves_json_contract():
    payload = {"token": "bearer syntheticPrivate456", "ordinary": "preserved"}
    output, _ = command("print(" + repr(json.dumps(payload)) + ")").generate("fixture")
    assert json.loads(output) == {"token": "[REDACTED]", "ordinary": "preserved"}


def test_ordinary_completion_bytes_are_preserved():
    payload = '{"ordinary": [1, 2], "text": "preserved"}'
    output, _ = command("print(" + repr(payload) + ")").generate("fixture")
    assert output == payload + "\n"


def test_unvalidated_provider_identity_is_not_returned():
    credential = "syntheticIdentityCredential456"
    payload = {"text": "ordinary", "provider": "token: bearer " + credential}
    output, execution = command(
        "print(" + repr(json.dumps(payload)) + ")", adapter="json"
    ).generate("fixture")
    assert output == "ordinary"
    assert credential not in json.dumps(execution.to_dict())
    assert execution.actual_provider == "command"


def test_known_literal_does_not_corrupt_json_numbers(monkeypatch):
    monkeypatch.setenv("SYNTHETIC_TOKEN", "123456")
    payload = {"text": "ordinary", "usage": {"output_tokens": 123456}}
    output, execution = command(
        "print(" + repr(json.dumps(payload)) + ")",
        adapter="json",
        env_allowlist=("SYNTHETIC_TOKEN",),
    ).generate("fixture")
    assert output == "ordinary"
    assert execution.usage == {"output_tokens": 123456}


@pytest.mark.parametrize(
    "text,exit_code,expected_category,expected_retryable",
    [
        (
            (
                "Error: unknown flag: --print-timeout\n"
                "Usage of agy:\n"
                "  --print-timeout  Optional time limit for print mode\n"
            ),
            2,
            "PROCESS_FAILURE",
            False,
        ),
        (
            "Usage:\n  cli [OPTIONS]\n  --timeout SECONDS  Command timeout\n",
            2,
            "PROCESS_FAILURE",
            False,
        ),
        (
            "flag provided but not defined: --print-timeout",
            1,
            "PROCESS_FAILURE",
            False,
        ),
        ("HTTP 14290 connection refused", 1, "PROCESS_FAILURE", False),
        ("command timed out after 30s", 1, "TIMEOUT", True),
        ("upstream request timed out", 2, "TIMEOUT", True),
        ("ReadTimeoutError: Upstream read timeout", 1, "TIMEOUT", True),
    ],
)
def test_failure_classification_avoids_cli_flag_false_positives(
    text, exit_code, expected_category, expected_retryable
):
    failure = classify_failure(text, exit_code=exit_code)
    assert failure["category"] == expected_category
    assert failure["retryable"] is expected_retryable


def test_agy_json_adapter_error_redacts_body_and_preserves_usage():
    payload = {
        "status": "ERROR",
        "conversation_id": "conv-err-1",
        "error": "rate limit api_key=secret-value",
        "usage": {"input_tokens": 4},
    }
    with pytest.raises(ProviderError, match="Agy CLI error") as caught:
        command(
            "import json; print(json.dumps(" + repr(payload) + "))", adapter="agy-json"
        ).generate("fixture")
    error = caught.value
    assert error.failure["category"] == "RATE_LIMIT"
    assert error.execution["actual_provider"] == "agy"
    assert error.execution["request_id"] == "conv-err-1"
    assert error.execution["usage"] == {"input_tokens": 4}
    assert "secret-value" not in str(error)
