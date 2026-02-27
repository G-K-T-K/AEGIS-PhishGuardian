import json
import os

WEIGHT_FILE = "agent_weights.json"

DEFAULT_WEIGHTS = {
    "URL Analyst": 1.0,
    "HTML Analyst": 1.0,
    "Content Analyst": 1.0,
    "Brand Analyst": 1.0,
    "Visual Analyst": 1.0,
    "Quishing Analyst": 1.0
}

SEVERITY_ADJUSTMENT = {
    "Low": 0.02,
    "Medium": 0.05,
    "High": 0.08
}


def load_weights():
    if not os.path.exists(WEIGHT_FILE):
        save_weights(DEFAULT_WEIGHTS)
        return DEFAULT_WEIGHTS.copy()

    with open(WEIGHT_FILE, "r") as f:
        return json.load(f)


def save_weights(weights):
    with open(WEIGHT_FILE, "w") as f:
        json.dump(weights, f, indent=2)


def reset_weights():
    save_weights(DEFAULT_WEIGHTS)
    return DEFAULT_WEIGHTS.copy()


def validate_and_update_weights(red_team_output):
    """
    Hybrid validation layer.
    Returns adaptive_log dict.
    """

    adaptive_log = {
        "vulnerability_detected": False,
        "details": "No adaptive learning triggered.",
        "updated_weights": None
    }

    if not red_team_output.get("vulnerability_detected"):
        return adaptive_log

    severity = red_team_output.get("severity", "Low")
    confidence = red_team_output.get("confidence", 0)

    if confidence < 0.6:
        adaptive_log["details"] = "Red Team confidence too low. No weight update."
        return adaptive_log

    if severity not in SEVERITY_ADJUSTMENT:
        adaptive_log["details"] = "Invalid severity level."
        return adaptive_log

    adjustment = SEVERITY_ADJUSTMENT[severity]
    weights = load_weights()

    failed_agents = red_team_output.get("failed_agents", [])
    strong_agents = red_team_output.get("strong_agents", [])

    for agent in failed_agents:
        if agent in weights:
            weights[agent] *= (1 - adjustment)

    for agent in strong_agents:
        if agent in weights:
            weights[agent] *= (1 + adjustment)

    # Clamp between 0.5 and 1.5
    for agent in weights:
        weights[agent] = max(0.5, min(1.5, weights[agent]))

    save_weights(weights)

    adaptive_log = {
        "vulnerability_detected": True,
        "severity": severity,
        "attack_vector": red_team_output.get("attack_vector"),
        "failed_agents": failed_agents,
        "strong_agents": strong_agents,
        "updated_weights": weights
    }

    return adaptive_log