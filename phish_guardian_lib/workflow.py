# workflow.py

import json
from langgraph.graph import StateGraph, END
from typing import TypedDict, List, Dict
from langchain_core.messages import HumanMessage
from urllib.parse import urlparse

from .config import llm
from .agents import prompts
from .tools import search_online_knowledge, take_screenshot_of_url
from .tools.qr_webpage_scanner import scan_webpage_for_qr
from .utils import image_to_base64
from .adaptive_utils import validate_and_update_weights, load_weights

MAX_DEBATE_ROUNDS = 2


# ================================
# GRAPH STATE
# ================================
class GraphState(TypedDict):
    webpage_data: dict
    screenshot: str
    specialist_analyses: Dict[str, str]
    debate_history: List[Dict]
    round_number: int
    consensus_reached: str
    verification_results: dict
    judge_verdict: str
    judge_reasoning: str
    malicious_intention: str
    adaptive_log: dict   # NEW
    red_team_raw: str


def create_agent_chain(prompt):
    return prompt | llm


# ================================
# INITIAL ANALYSIS (Round 1)
# ================================
def initial_analysis(state: GraphState):
    print("--- Running Initial Analysis (Round 1) ---")
    data = state['webpage_data']
    current_analyses = {}

    # -------------------------------
    # QUISHING ANALYST
    # -------------------------------
    qr_urls = scan_webpage_for_qr(
        data['html_content'],
        state['screenshot']
    )

    qr_evidence = []
    qr_claim = "Benign"
    qr_confidence = 0.6

    if qr_urls:
        qr_claim = "Phishing"
        qr_confidence = 0.9
        qr_evidence.append("Embedded QR code detected.")

        for qr_url in qr_urls:
            qr_evidence.append(f"QR Payload URL: {qr_url}")
            parsed = urlparse(qr_url)
            qr_domain = parsed.netloc

            try:
                domain_check = search_online_knowledge.invoke({
                    "query": qr_domain,
                    "search_type": "domain"
                })
                qr_evidence.append(f"QR Domain Reputation: {domain_check}")
            except Exception:
                qr_evidence.append("QR Domain Reputation: Unable to verify.")
    else:
        qr_evidence.append("No embedded QR codes detected.")

    qr_report = f"""
Claim: {qr_claim}
Confidence: {qr_confidence}
Evidence:
- """ + "\n- ".join(qr_evidence)

    current_analyses["Quishing Analyst"] = qr_report

    # -------------------------------
    # TEXT ANALYSTS
    # -------------------------------
    text_analysts = {
        "URL Analyst": create_agent_chain(prompts.url_analyst_prompt),
        "HTML Analyst": create_agent_chain(prompts.html_analyst_prompt),
        "Content Analyst": create_agent_chain(prompts.content_analyst_prompt),
        "Brand Analyst": create_agent_chain(prompts.brand_analyst_prompt),
    }

    for name, agent_chain in text_analysts.items():
        result = agent_chain.invoke(data)
        current_analyses[name] = result.content

    # -------------------------------
    # VERIFICATION
    # -------------------------------
    domain = data['domain']

    try:
        brand_response = current_analyses['Brand Analyst']
        identified_brand = next(
            line for line in brand_response.split('\n')
            if 'Identified Brand:' in line
        ).split(':')[1].strip()
        if identified_brand.lower() == "n/a":
            identified_brand = "Unknown"
    except:
        identified_brand = "Unknown"

    domain_results = search_online_knowledge.invoke({
        "query": domain,
        "search_type": "domain"
    })

    keywords_for_search = ' '.join(data['cleaned_text'].split()[:15])

    brand_results = search_online_knowledge.invoke({
        "query": identified_brand,
        "search_type": "brand",
        "content_keywords": keywords_for_search
    })

    verification_results = {
        "domain_results": domain_results,
        "brand_results": brand_results,
        "identified_brand": identified_brand
    }

    # -------------------------------
    # VISUAL ANALYST
    # -------------------------------
    legitimate_domains = verification_results.get('brand_results', [])
    original_domain = data['domain']

    if not legitimate_domains:
        visual_report = "Skipped: No legitimate brand found."
    else:
        best_match_domain = legitimate_domains[0]
        legitimate_url = f"https://{best_match_domain}"
        legit_screenshot_path = take_screenshot_of_url.invoke(legitimate_url)

        if "Error:" in legit_screenshot_path:
            visual_report = legit_screenshot_path
        else:
            suspicious_b64 = image_to_base64(state['screenshot'])
            legitimate_b64 = image_to_base64(legit_screenshot_path)

            vision_llm_input = [HumanMessage(content=[
                {"type": "text", "text": prompts.visual_anomaly_prompt.template},
                {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{suspicious_b64}"}},
                {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{legitimate_b64}"}}
            ])]

            report = llm.invoke(vision_llm_input)
            visual_report = report.content

    current_analyses["Visual Analyst"] = visual_report

    round_summary = {"round": 1, "analyses": current_analyses}

    return {
        "specialist_analyses": current_analyses,
        "debate_history": [round_summary],
        "round_number": 1,
        "verification_results": verification_results
    }


# ================================
# MODERATOR
# ================================
def run_moderator(state: GraphState):
    formatted = "\n\n".join(
        [f"**{agent}**:\n{report}" for agent, report in state['specialist_analyses'].items()]
    )

    decision = create_agent_chain(prompts.moderator_prompt).invoke(
        {"latest_analyses": formatted}
    ).content.strip()

    if "CONSENSUS" in decision:
        return {"consensus_reached": "CONSENSUS"}
    return {"consensus_reached": "CONFLICT"}


# ================================
# DEBATE ROUND
# ================================
def run_debate_round(state: GraphState):
    round_number = state['round_number'] + 1
    debate_history_str = json.dumps(state['debate_history'], indent=2)
    data = state['webpage_data']

    personas = {
        "URL Analyst": "URL cybersecurity expert",
        "HTML Analyst": "HTML security expert",
        "Content Analyst": "language threat analyst",
        "Brand Analyst": "brand impersonation expert",
    }

    current_analyses = {}
    current_analyses['Visual Analyst'] = state['specialist_analyses']['Visual Analyst']
    current_analyses['Quishing Analyst'] = state['specialist_analyses']['Quishing Analyst']

    for name in personas:
        debate_prompt = prompts.debate_specialist_prompt.format(
            agent_persona=personas[name],
            round_number=round_number,
            debate_history=debate_history_str,
            url=data['url'],
            html_content=data['html_content'],
            cleaned_text=data['cleaned_text']
        )
        result = llm.invoke(debate_prompt)
        current_analyses[name] = result.content

    round_summary = {"round": round_number, "analyses": current_analyses}

    return {
        "specialist_analyses": current_analyses,
        "debate_history": state['debate_history'] + [round_summary],
        "round_number": round_number
    }


# ================================
# JUDGE
# ================================
def run_judge(state: GraphState):
    history_str = json.dumps(state['debate_history'], indent=2)
    verification_str = json.dumps(state['verification_results'], indent=2)

    verdict_text = create_agent_chain(prompts.judge_prompt).invoke({
        "debate_history": history_str,
        "verification_results": verification_str
    }).content

    decision = "PHISHING" if "PHISHING" in verdict_text.upper() else "BENIGN"

    return {
        "judge_verdict": decision,
        "judge_reasoning": verdict_text
    }


# ================================
# INTENT AGENT
# ================================
def run_intent_agent(state: GraphState):
    analyses_str = json.dumps(state['debate_history'][-1]['analyses'], indent=2)

    intention = create_agent_chain(
        prompts.intent_agent_prompt
    ).invoke({"analyses": analyses_str})

    return {"malicious_intention": intention.content}


# ================================
# RED TEAM (HYBRID ADAPTIVE)
# ================================
def run_red_team(state: GraphState):
    print("--- Running Red Team Simulation (Hybrid Mode) ---")

    history_str = json.dumps(state['debate_history'], indent=2)
    verdict = state['judge_verdict']

    red_prompt = f"""
You are a cybersecurity Red Team adversary.

System classified page as: {verdict}

Return STRICT JSON in this format:

{{
  "structured": {{
    "robustness_score": 0-10,
    "evasion_possible": true/false,
    "attack_surface_level": "Low/Medium/High",
    "weak_agents": [],
    "strong_agents": [],
    "severity": "Low/Medium/High",
    "confidence": 0-1
  }},
  "reasoning": "Provide full adversarial explanation including weaknesses, evasion strategies, and system critique."
}}

Debate:
{history_str}
"""

    result = llm.invoke(red_prompt)
    raw_output = result.content.strip()

    import re

    structured = {}
    reasoning = raw_output  # default fallback
    adaptive_log = {
        "learning_occurred": False,
        "message": "No adaptive learning triggered."
    }

    try:
        # Remove markdown fences if Gemini adds them
        cleaned = re.sub(r"```json", "", raw_output)
        cleaned = re.sub(r"```", "", cleaned).strip()

        # Extract first valid JSON object
        json_match = re.search(r"\{.*\}", cleaned, re.DOTALL)

        if json_match:
            parsed = json.loads(json_match.group())

            structured = parsed.get("structured", {})
            reasoning = parsed.get("reasoning", raw_output)

            # Only trigger adaptive learning if structured data exists
            if structured:
                adaptive_log = validate_and_update_weights(structured)

    except Exception:
        # If parsing fails, keep defaults (no crash)
        pass

    return {
        "adaptive_log": adaptive_log,
        "red_team_raw": reasoning
    }

# ================================
# ROUTING
# ================================
def should_continue_debate(state: GraphState):
    if state['round_number'] >= MAX_DEBATE_ROUNDS:
        return "end_debate"
    if state.get("consensus_reached") == "CONSENSUS":
        return "end_debate"
    return "continue_debate"


def should_run_intent_analysis(state: GraphState):
    return "run_intent_agent" if state["judge_verdict"] == "PHISHING" else "run_red_team"


# ================================
# BUILD GRAPH
# ================================
workflow = StateGraph(GraphState)

workflow.add_node("initial_analysis", initial_analysis)
workflow.add_node("run_moderator", run_moderator)
workflow.add_node("run_debate_round", run_debate_round)
workflow.add_node("run_judge", run_judge)
workflow.add_node("run_intent_agent", run_intent_agent)
workflow.add_node("run_red_team", run_red_team)

workflow.set_entry_point("initial_analysis")

workflow.add_edge("initial_analysis", "run_moderator")
workflow.add_edge("run_debate_round", "run_moderator")
workflow.add_edge("run_intent_agent", "run_red_team")
workflow.add_edge("run_red_team", END)

workflow.add_conditional_edges(
    "run_moderator",
    should_continue_debate,
    {
        "continue_debate": "run_debate_round",
        "end_debate": "run_judge"
    }
)

workflow.add_conditional_edges(
    "run_judge",
    should_run_intent_analysis,
    {
        "run_intent_agent": "run_intent_agent",
        "run_red_team": "run_red_team"
    }
)

app = workflow.compile()