"""Heuristic MITRE ATT&CK mapper.

Maps observable flow-level behavior to a likely ATT&CK technique/tactic using
explicit rules. This is a starting point for investigation, NOT an authoritative
classification.

Returns a dict with: technique_id, technique, tactic_id, tactic, confidence.
"""

from __future__ import annotations

from typing import Dict


def map_to_attack(features: Dict[str, float]) -> Dict[str, str]:
    """Map a flow feature dict to a likely MITRE ATT&CK technique.

    Rule order matters: the first matching condition wins. Falls back to a
    low-confidence C2 (Application Layer Protocol) suggestion.
    """
    if features["port_diversity"] > 50:
        return {
            "technique_id": "T1046",
            "technique": "Network Service Scanning",
            "tactic_id": "TA0007",
            "tactic": "Discovery",
            "confidence": "medium",
        }

    if features["connection_count"] > 100:
        return {
            "technique_id": "T1110",
            "technique": "Brute Force",
            "tactic_id": "TA0006",
            "tactic": "Credential Access",
            "confidence": "medium",
        }

    if features["packet_rate"] > 1000:
        return {
            "technique_id": "T1498",
            "technique": "Network Denial of Service",
            "tactic_id": "TA0040",
            "tactic": "Impact",
            "confidence": "high",
        }

    return {
        "technique_id": "T1071",
        "technique": "Application Layer Protocol",
        "tactic_id": "TA0011",
        "tactic": "Command and Control",
        "confidence": "low",
    }


if __name__ == "__main__":
    from demo import generate_event

    for atk in (None, "port_scan", "brute_force", "dos", "c2_beacon"):
        label = atk or "benign"
        mapping = map_to_attack(generate_event(atk))
        print(f"{label}: {mapping['technique_id']} {mapping['technique']} "
              f"({mapping['confidence']})")
