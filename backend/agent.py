"""Gemini analyst assistant.

Produces a short, analyst-friendly summary and suggested mitigations for a
detected anomaly. Gemini is used ONLY for interpretation and response
formatting -- never for detection.

Fails gracefully: if no API key is configured or the SDK/network is
unavailable, ``summarize`` returns None so the pipeline keeps running.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

try:
    import google.generativeai as genai  # type: ignore
    GENAI_AVAILABLE = True
except Exception:  # pragma: no cover - SDK optional
    GENAI_AVAILABLE = False

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
GEMINI_MODEL = os.getenv("NYX_GEMINI_MODEL", "gemini-1.5-flash")


def _build_prompt(
    risk: float,
    shap_top3: List[Tuple[str, float]],
    mitre: Dict[str, Any],
) -> str:
    """Build the analyst prompt exactly as specified in the README."""
    return f"""
You are a network security analyst assistant.
A network anomaly was detected with:

- Risk score: {risk}/100
- Top anomaly indicators: {shap_top3}
- Likely MITRE technique: {mitre["technique"]} ({mitre["technique_id"]})
- Confidence: {mitre["confidence"]}

Return JSON only:
{{
    "summary": "one sentence explanation",
    "severity": "low|medium|high|critical",
    "mitigations": ["action 1", "action 2", "action 3"],
    "analyst_note": "what to investigate next"
}}
"""


def _parse_json(text: str) -> Optional[Dict[str, Any]]:
    """Extract a JSON object from the model response."""
    if not text:
        return None
    # Strip markdown code fences if present.
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?", "", cleaned).strip()
    cleaned = re.sub(r"```$", "", cleaned).strip()
    try:
        return json.loads(cleaned)
    except Exception:
        # Fall back to the first {...} block in the text.
        match = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if match:
            try:
                return json.loads(match.group(0))
            except Exception:
                return None
    return None


_configured = False


def _ensure_configured() -> bool:
    global _configured
    if not GENAI_AVAILABLE or not GEMINI_API_KEY:
        return False
    if not _configured:
        try:
            genai.configure(api_key=GEMINI_API_KEY)
            _configured = True
        except Exception:
            return False
    return True


def summarize(
    risk: float,
    shap_top: List[Tuple[str, float]],
    mitre: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Return an analyst summary dict, or None if unavailable.

    Output shape:
        {
          "summary": str,
          "severity": "low"|"medium"|"high"|"critical",
          "mitigations": [str, ...],
          "analyst_note": str
        }
    """
    if not _ensure_configured():
        return None

    prompt = _build_prompt(risk, shap_top, mitre)
    try:
        model = genai.GenerativeModel(GEMINI_MODEL)
        response = model.generate_content(prompt)
        text = getattr(response, "text", None)
        return _parse_json(text) if text else None
    except Exception:
        return None


if __name__ == "__main__":
    demo_shap = [("port_diversity", 0.42), ("packet_rate", 0.31), ("connection_count", 0.18)]
    demo_mitre = {
        "technique_id": "T1046",
        "technique": "Network Service Scanning",
        "confidence": "medium",
    }
    result = summarize(91.0, demo_shap, demo_mitre)
    if result is None:
        print("Gemini unavailable (no API key or SDK). Pipeline still runs.")
    else:
        print(json.dumps(result, indent=2))
