"""P1-7：凭据错误源头与模型初始化降级日志脱敏。

覆盖：
- ``_read_key`` / ``get_key`` 在无 ``CODERISK_KEY_DIR`` 与目录设置但文件缺失时
  均保持 ``FileNotFoundError``，消息保留 provider 与错误类别，不包含密钥目录名、
  旧 key 文件名、环境变量清单或绝对/临时路径；
- ``model_init_failure_summary`` 按异常类别汇总，不输出原始异常文本或模型显示名；
- no-key CLI e2e：控制台与 JSON/Markdown/HTML/SARIF 不含敏感配置信息，且保留
  阶段初始化失败与降级诊断。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from codeark.models.factory import ModelProvider, get_key, model_init_failure_summary

ROOT = Path(__file__).resolve().parents[1]
SENSITIVE = (
    "CODERISK_KEY_DIR",
    "my-tokenrouter.txt",
    "my-kimi-key.txt",
    "Radeon Cloud.txt",
    "TOKENROUTER_API_KEY",
    "MOONSHOT_API_KEY",
    "AMD_API_KEY",
)
MODEL_DISPLAY_NAMES = (
    "GLM-5.3",
    "DeepSeek-V4-Flash",
    "DeepSeek-V4-Pro",
    "Kimi-K3",
    "Qwen-3.8-Flash-Next",
)
PROVIDERS = (
    ModelProvider.GLM,
    ModelProvider.KIMI,
    ModelProvider.DEEPSEEK,
    ModelProvider.QWEN,
    ModelProvider.AMD,
)


def _clear_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith("ARCA_") or name in (
            "CODERISK_KEY_DIR",
            "TOKENROUTER_API_KEY",
            "MOONSHOT_API_KEY",
            "AMD_API_KEY",
            "LOCAL_API_KEY",
        ):
            monkeypatch.delenv(name, raising=False)


def test_get_key_without_key_dir_is_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_credentials(monkeypatch)
    for provider in PROVIDERS:
        with pytest.raises(FileNotFoundError) as excinfo:
            get_key(provider)
        msg = str(excinfo.value)
        assert provider.value in msg
        assert "凭据未正确配置" in msg
        for token in SENSITIVE:
            assert token not in msg, token


def test_get_key_english_message_keeps_provider_and_category(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_credentials(monkeypatch)
    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    with pytest.raises(FileNotFoundError) as excinfo:
        get_key(ModelProvider.GLM)
    msg = str(excinfo.value)
    assert "provider 'glm'" in msg
    assert "credentials are not configured" in msg
    assert "missing credential file" in msg
    for token in SENSITIVE:
        assert token not in msg, token


def test_get_key_with_key_dir_missing_file_never_leaks_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_credentials(monkeypatch)
    key_dir = tmp_path / "secret-key-dir"
    key_dir.mkdir()
    monkeypatch.setenv("CODERISK_KEY_DIR", str(key_dir))
    for provider in PROVIDERS:
        with pytest.raises(FileNotFoundError) as excinfo:
            get_key(provider)
        msg = str(excinfo.value)
        assert provider.value in msg
        assert "凭据未正确配置" in msg
        assert str(tmp_path) not in msg
        assert str(key_dir) not in msg
        assert "secret-key-dir" not in msg
        for token in SENSITIVE:
            assert token not in msg, token


def test_get_key_permission_error_keeps_permission_category(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_credentials(monkeypatch)
    key_dir = tmp_path / "secret-key-dir"
    key_dir.mkdir()
    (key_dir / "my-tokenrouter.txt").write_text("sk-hidden-value", encoding="utf-8")
    monkeypatch.setenv("CODERISK_KEY_DIR", str(key_dir))

    def _deny_read(self: Path, *args: object, **kwargs: object) -> str:
        raise PermissionError(f"permission denied: {self}")

    monkeypatch.setattr(Path, "read_text", _deny_read)
    with pytest.raises(PermissionError) as excinfo:
        get_key(ModelProvider.GLM)
    msg = str(excinfo.value)
    assert "glm" in msg
    assert "权限不足" in msg
    assert "凭据文件缺失" not in msg
    assert "sk-hidden-value" not in msg
    assert str(tmp_path) not in msg
    assert "secret-key-dir" not in msg
    for token in SENSITIVE:
        assert token not in msg, token


def test_get_key_other_read_error_is_not_reported_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_credentials(monkeypatch)
    key_dir = tmp_path / "secret-key-dir"
    key_dir.mkdir()
    (key_dir / "my-tokenrouter.txt").write_text("sk-hidden-value", encoding="utf-8")
    monkeypatch.setenv("CODERISK_KEY_DIR", str(key_dir))

    def _fail_read(self: Path, *args: object, **kwargs: object) -> str:
        raise OSError(f"read failed for {self}")

    monkeypatch.setattr(Path, "read_text", _fail_read)
    with pytest.raises(OSError) as excinfo:
        get_key(ModelProvider.GLM)
    err = excinfo.value
    assert type(err) is OSError
    msg = str(err)
    assert "glm" in msg
    assert "读取失败" in msg
    assert "凭据文件缺失" not in msg
    assert "sk-hidden-value" not in msg
    assert str(tmp_path) not in msg
    assert "secret-key-dir" not in msg
    for token in SENSITIVE:
        assert token not in msg, token


def test_get_key_invalid_utf8_credential_file_is_sanitized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_credentials(monkeypatch)
    key_dir = tmp_path / "secret-key-dir"
    key_dir.mkdir()
    (key_dir / "my-tokenrouter.txt").write_bytes(b"\xff\xfeINVALID-RAW-BYTES")
    monkeypatch.setenv("CODERISK_KEY_DIR", str(key_dir))
    with pytest.raises(OSError) as excinfo:
        get_key(ModelProvider.GLM)
    err = excinfo.value
    assert type(err) is OSError
    msg = str(err)
    assert "glm" in msg
    assert "读取失败" in msg
    assert "凭据文件缺失" not in msg
    assert "INVALID-RAW-BYTES" not in msg
    assert str(tmp_path) not in msg
    assert "secret-key-dir" not in msg
    for token in SENSITIVE:
        assert token not in msg, token


def test_get_key_env_override_still_works(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_credentials(monkeypatch)
    monkeypatch.setenv("TOKENROUTER_API_KEY", "sk-test-value-not-printed")
    assert get_key(ModelProvider.GLM) == "sk-test-value-not-printed"


def test_model_init_failure_summary_aggregates_categories_without_raw_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_credentials(monkeypatch)
    failures = [
        FileNotFoundError("secret path /home/user/my-tokenrouter.txt"),
        FileNotFoundError("C:\\Users\\dev\\Radeon Cloud.txt"),
        ValueError("bad endpoint https://secret.example/v1"),
    ]
    msg = model_init_failure_summary("Scout", failures)
    assert "Scout" in msg
    assert "3 个候选均不可用" in msg
    assert "凭据未配置 x2" in msg
    assert "ValueError x1" in msg
    for secret in ("my-tokenrouter.txt", "/home/user", "Radeon Cloud.txt", "secret.example", "secret path"):
        assert secret not in msg


def test_no_key_cli_does_not_leak_credentials_and_keeps_degradation(
    tmp_path: Path,
) -> None:
    out = tmp_path / "out"
    env = dict(os.environ)
    for name in list(env):
        if name.startswith("ARCA_") or name in (
            "CODERISK_KEY_DIR",
            "TOKENROUTER_API_KEY",
            "MOONSHOT_API_KEY",
            "AMD_API_KEY",
            "LOCAL_API_KEY",
        ):
            env.pop(name, None)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    r = subprocess.run(
        [
            sys.executable, "-m", "codeark.cli", "scan",
            str(ROOT / "demo" / "vuln-demo-repo"),
            "--formats", "json,markdown,html,sarif", "--out", str(out),
        ],
        env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=ROOT, timeout=120,
    )
    assert r.returncode == 0, r.stderr
    combined = r.stdout + "\n" + r.stderr
    for token in (*SENSITIVE, *MODEL_DISPLAY_NAMES):
        assert token not in combined, token
    assert "[Scout] 模型初始化失败：3 个候选均不可用" in combined
    assert "[Verify] 模型初始化失败：4 个候选均不可用" in combined
    assert "[Deepen] 模型初始化失败：4 个候选均不可用" in combined
    assert "[Arbiter] 模型初始化失败：4 个候选均不可用" in combined
    assert "凭据未配置" in combined
    assert "降级为规则基线假设" in combined
    assert "降级为规则证实口径" in combined
    assert "输出占位链并记降级" in combined
    assert "切换确定性兜底定稿" in combined

    for fname in ("report.json", "report.md", "report.html", "report.sarif"):
        text = (out / fname).read_text(encoding="utf-8")
        for token in (*SENSITIVE, *MODEL_DISPLAY_NAMES):
            assert token not in text, f"{token} in {fname}"
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert set(report["meta"]["node_errors"]) == {"scout", "verify", "deepen", "arbiter"}
