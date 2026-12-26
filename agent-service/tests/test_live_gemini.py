from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from app.config import Settings
from app.graph import AgentOrchestrator
from app.llm import create_gemini_chat_model
from app.schemas import IncidentBundle

CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "contracts"


@pytest.mark.live
def test_live_gemini_investigation_if_configured() -> None:
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        pytest.skip("GEMINI_API_KEY not set")

    settings = Settings(GEMINI_API_KEY=api_key)
    model = create_gemini_chat_model(settings)
    orch = AgentOrchestrator(settings, model=model)
    bundle = IncidentBundle.model_validate(
        json.loads((CONTRACTS_DIR / "incident_bundle.sample.json").read_text(encoding="utf-8"))
    )

    res = orch.investigate(bundle)
    assert res.source == "gemini"
    assert res.report.headline
    assert len(res.report.findings) >= 1
