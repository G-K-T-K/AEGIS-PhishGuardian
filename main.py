import sys
import io
import json
import pathlib
import tempfile
import webbrowser

# Fix Unicode encoding on Windows
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

from phish_guardian_lib.workflow import app as phish_guardian_app
from phish_guardian_lib.utils import preprocess_webpage
from phish_guardian_lib.tools.web_fetcher_tool import fetch_webpage_content


def analyze_url(url: str):
    """
    Runs full PhishGuardian Phase 2:
    - Debate
    - Quishing Detection
    - Judge
    - Intent Agent
    - Red Team
    - Adaptive Learning
    """

    print(f"\n--- Starting PhishGuardian Analysis for: {url} ---")

    # ================================
    # STEP 1: Fetch Webpage
    # ================================
    web_data = fetch_webpage_content.invoke(url)

    if "error" in web_data:
        print(web_data["error"])
        return

    html_content = web_data["html_content"]
    screenshot_path = web_data["screenshot_path"]

    # ================================
    # STEP 2: Preprocess
    # ================================
    preprocessed_data = preprocess_webpage(url, html_content)

    # ================================
    # STEP 3: Initialize Graph State
    # 🔥 IMPORTANT: initialize adaptive + red team keys
    # ================================
    initial_state = {
        "webpage_data": preprocessed_data,
        "screenshot": screenshot_path,
        "debate_history": [],
        "round_number": 0,
        "adaptive_log": {},       # ensure persistence
        "red_team_raw": ""        # ensure persistence
    }

    # ================================
    # STEP 4: Execute Workflow
    # ================================
    final_state = phish_guardian_app.invoke(initial_state)

    print("DEBUG FINAL STATE KEYS:", final_state.keys())

    debate_history = final_state.get("debate_history", [])
    if not debate_history:
        print("No debate history returned.")
        return

    # ================================
    # STEP 5: Build Final Report Object
    # ================================
    report = {
        "decision": final_state.get("judge_verdict", "UNKNOWN"),
        "reasoning": final_state.get("judge_reasoning", "No reasoning provided."),
        "malicious_intention": final_state.get("malicious_intention", "N/A"),

        "debate_summary": debate_history,

        "verification_data": final_state.get("verification_results", {
            "domain_results": [],
            "brand_results": [],
            "identified_brand": "Unknown"
        }),

        # 🔴 Raw Red Team Output
        "red_team_analysis": final_state.get(
            "red_team_raw",
            "No red team analysis available."
        ),

        # 🧠 Adaptive Learning Output
        "adaptive_log": final_state.get("adaptive_log", {
            "learning_occurred": False,
            "message": "No adaptive learning triggered."
        })
    }

    print("\n--- PhishGuardian Final Report ---")
    print(json.dumps(report, indent=2))
    print("----------------------------------")

    # ================================
    # STEP 6: Inject Into HTML Template
    # ================================
    try:
        template_path = pathlib.Path("templat.html")

        if not template_path.exists():
            print("Template file templat.html not found.")
            return

        html = template_path.read_text(encoding="utf-8")

        marker = "const reportData = "
        start = html.find(marker)

        if start == -1:
            print("Marker 'const reportData = ' not found.")
            return

        obj_start = html.find("{", start)
        if obj_start == -1:
            print("Could not locate reportData object start.")
            return

        depth = 0
        idx = obj_start
        end_idx = -1

        while idx < len(html):
            if html[idx] == "{":
                depth += 1
            elif html[idx] == "}":
                depth -= 1
                if depth == 0:
                    end_idx = idx
                    break
            idx += 1

        if end_idx == -1:
            print("Could not find matching closing brace.")
            return

        before = html[:start]
        after = html[end_idx + 1:]

        injected_obj = json.dumps(report, indent=2)

        new_html = before + marker + injected_obj + after

        tmp_file = pathlib.Path(tempfile.gettempdir()) / "phishguardian_report.html"
        tmp_file.write_text(new_html, encoding="utf-8")

        webbrowser.open_new_tab(tmp_file.as_uri())
        print(f"Opened report in browser: {tmp_file}")

    except Exception as e:
        print(f"Failed to render/open HTML report: {e}")


if __name__ == "__main__":

    # 🔥 Change URL for testing
    sample_url = "https://storage-uuu-45t45aa.sfo3.digitaloceanspaces.com/cloud_billing_v6z.html?"
    analyze_url(sample_url)