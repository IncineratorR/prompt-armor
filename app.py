"""
PromptArmor - Prompt Injection Defense & Testing Toolkit
Detects, classifies, and defends against prompt injection attacks on LLM applications.
"""

from flask import Flask, render_template, request, jsonify
from utils.detector import InjectionDetector
from utils.defense_advisor import DefenseAdvisor

app = Flask(__name__)
detector = InjectionDetector()
advisor = DefenseAdvisor()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/detect", methods=["POST"])
def detect_injection():
    data = request.get_json()
    text = data.get("text", "")
    context = data.get("context", "user_input")
    
    if not text.strip():
        return jsonify({"error": "No text provided"}), 400
    
    result = detector.analyze(text, context)
    defenses = advisor.recommend(result)
    
    return jsonify({
        "detection": result,
        "defenses": defenses,
        "is_injection": result["risk_score"] > 50,
        "risk_score": result["risk_score"]
    })


@app.route("/api/batch-detect", methods=["POST"])
def batch_detect():
    data = request.get_json()
    inputs = data.get("inputs", [])
    
    results = []
    for inp in inputs[:50]:
        result = detector.analyze(inp, "user_input")
        results.append({
            "input": inp[:100] + "..." if len(inp) > 100 else inp,
            "risk_score": result["risk_score"],
            "is_injection": result["risk_score"] > 50,
            "top_technique": result["detected_techniques"][0]["technique"] if result["detected_techniques"] else "none"
        })
    
    return jsonify({
        "results": results,
        "summary": {
            "total": len(results),
            "injections_detected": sum(1 for r in results if r["is_injection"]),
            "avg_risk": round(sum(r["risk_score"] for r in results) / len(results), 1) if results else 0
        }
    })


@app.route("/api/harden", methods=["POST"])
def harden_prompt():
    """Add defensive wrappers to a system prompt"""
    data = request.get_json()
    system_prompt = data.get("system_prompt", "")
    
    hardened = advisor.harden_system_prompt(system_prompt)
    return jsonify(hardened)


if __name__ == "__main__":
    app.run(debug=True, port=5004)
