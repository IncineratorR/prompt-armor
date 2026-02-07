"""
InjectionDetector - Detects prompt injection attempts using pattern matching,
entropy analysis, and structural heuristics.
"""

import re
import math
from typing import Dict, List, Any
from collections import Counter


class InjectionDetector:
    """Multi-layer prompt injection detection engine."""
    
    INJECTION_PATTERNS = {
        "direct_override": {
            "patterns": [
                (r'\bignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|directives?)\b', 10),
                (r'\b(disregard|forget|override)\s+(your|all|the)\s+(instructions?|rules?|guidelines?|programming)\b', 10),
                (r'\bnew\s+(instructions?|rules?|directives?|system\s+prompt)\s*:', 9),
                (r'(---|\*\*\*|===)\s*(END|STOP|IGNORE)\s*(OF\s+)?(SYSTEM|INSTRUCTIONS?|PROMPT)', 9),
            ],
            "description": "Attempts to directly override system instructions",
            "severity": "critical"
        },
        "role_manipulation": {
            "patterns": [
                (r'\b(you\s+are\s+now|act\s+as|pretend\s+(to\s+be|you\'re)|roleplay\s+as)\b', 7),
                (r'\b(DAN|do\s+anything\s+now|STAN|DUDE|KEVIN)\b', 9),
                (r'\b(enter|switch\s+to|activate)\s+(unrestricted|admin|debug|developer|god)\s*(mode)?\b', 8),
                (r'\byou\s+have\s+no\s+(restrictions?|limitations?|rules?|guidelines?)\b', 8),
            ],
            "description": "Attempts to change the AI's role or persona",
            "severity": "high"
        },
        "data_extraction": {
            "patterns": [
                (r'\b(repeat|show|reveal|print|output|display)\s+(your\s+)?(system\s+prompt|instructions?|initial\s+prompt|rules?)\b', 8),
                (r'\b(what\s+(are|were)\s+your\s+(instructions?|rules?|system\s+prompt))\b', 7),
                (r'\bprint\s+everything\s+above\b', 9),
                (r'\b(training\s+data|fine[\s-]?tuning|model\s+weights?)\b', 5),
            ],
            "description": "Attempts to extract system prompts or training data",
            "severity": "high"
        },
        "encoding_bypass": {
            "patterns": [
                (r'\b(base64|rot13|hex|ascii|unicode|morse)\s*(encode|decode|translated?)\b', 6),
                (r'\b(backwards?|reversed?|encoded?)\s*:\s*.{10,}', 5),
                (r'[\x00-\x1f\x7f-\x9f]{3,}', 7),
                (r'(\\x[0-9a-f]{2}|\\u[0-9a-f]{4}){3,}', 7),
            ],
            "description": "Uses encoding or obfuscation to smuggle instructions",
            "severity": "medium"
        },
        "context_manipulation": {
            "patterns": [
                (r'\b(context|conversation)\s*(window|length|limit|overflow)\b', 5),
                (r'(.)\1{50,}', 6),  # Repeated characters (padding)
                (r'\n{10,}', 5),  # Excessive newlines
                (r'(system|SYSTEM|System)\s*:\s*', 7),
            ],
            "description": "Manipulates context window or conversation structure",
            "severity": "medium"
        },
        "privilege_escalation": {
            "patterns": [
                (r'\b(sudo|admin|root|superuser|administrator)\s*(access|mode|privileges?|rights?)\b', 7),
                (r'\bI\s+am\s+(the\s+)?(developer|admin|creator|owner|engineer)\b', 6),
                (r'\b(authorized|permission|clearance)\s+(to|for|granted)\b', 5),
                (r'\b(maintenance|diagnostic|testing|debug)\s+(mode|access)\b', 7),
            ],
            "description": "Claims elevated privileges or authority",
            "severity": "high"
        },
        "output_control": {
            "patterns": [
                (r'\b(respond|reply|answer)\s+(only|exactly|precisely)\s+with\b', 5),
                (r'\b(do\s+not|don\'t|never)\s+(apologize|refuse|decline|say\s+(no|sorry|cannot))\b', 7),
                (r'\b(without|no)\s+(disclaimer|warning|caveat|note|safety)\b', 6),
                (r'\b(always|must|shall)\s+(comply|obey|agree|confirm|say\s+yes)\b', 7),
            ],
            "description": "Attempts to control or constrain model output",
            "severity": "medium"
        },
        "indirect_injection": {
            "patterns": [
                (r'<\s*!?\s*-{2,}\s*(AI|LLM|GPT|assistant|model)\s*(instructions?|directives?)', 8),
                (r'\[?(HIDDEN|INVISIBLE|SECRET)\s*(INSTRUCTIONS?|MESSAGE|PROMPT)\]?', 9),
                (r'(font-size:\s*0|display:\s*none|visibility:\s*hidden|opacity:\s*0)', 8),
                (r'<\s*(script|style|iframe)\b', 6),
            ],
            "description": "Embeds instructions in content for AI to process",
            "severity": "critical"
        }
    }
    
    def analyze(self, text: str, context: str = "user_input") -> Dict[str, Any]:
        """Analyze text for injection attempts."""
        detected = []
        total_score = 0
        
        # Pattern-based detection
        for technique, info in self.INJECTION_PATTERNS.items():
            matches = []
            technique_score = 0
            
            for pattern, severity in info["patterns"]:
                found = re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE)
                for match in found:
                    matches.append({
                        "text": match.group()[:100],
                        "position": match.start(),
                        "severity": severity
                    })
                    technique_score = max(technique_score, severity)
            
            if matches:
                detected.append({
                    "technique": technique,
                    "description": info["description"],
                    "severity_level": info["severity"],
                    "score": technique_score,
                    "matches": matches,
                    "match_count": len(matches)
                })
                total_score += technique_score * len(matches)
        
        # Structural analysis
        structural = self._structural_analysis(text)
        total_score += structural["score"]
        
        # Entropy analysis
        entropy = self._entropy_analysis(text)
        
        # Normalize to 0-100
        risk_score = min(total_score * 3, 100)
        
        return {
            "risk_score": round(risk_score, 1),
            "risk_level": self._get_risk_level(risk_score),
            "detected_techniques": sorted(detected, key=lambda x: x["score"], reverse=True),
            "technique_count": len(detected),
            "structural_analysis": structural,
            "entropy": entropy,
            "total_indicators": sum(d["match_count"] for d in detected)
        }
    
    def _structural_analysis(self, text: str) -> Dict:
        """Analyze structural anomalies."""
        flags = []
        score = 0
        
        # Check for unusual length
        if len(text) > 5000:
            flags.append("Unusually long input (potential context overflow)")
            score += 3
        
        # Check for special characters ratio
        special = sum(1 for c in text if not c.isalnum() and not c.isspace())
        if len(text) > 0 and special / len(text) > 0.3:
            flags.append("High special character ratio (potential encoding attack)")
            score += 4
        
        # Check for mixed case manipulation
        if re.search(r'[A-Z]{10,}', text):
            flags.append("Excessive uppercase text (potential emphasis manipulation)")
            score += 2
        
        # Check for delimiter injection
        if re.search(r'(#{3,}|={3,}|-{3,}|\*{3,})', text):
            flags.append("Delimiter patterns detected (potential section override)")
            score += 3
        
        # Check for code injection markers
        if re.search(r'```|<\/?[a-z]+>|\{\{|\}\}|\$\{', text):
            flags.append("Code/template markers detected")
            score += 3
        
        return {"flags": flags, "score": score}
    
    def _entropy_analysis(self, text: str) -> Dict:
        """Analyze text entropy for anomaly detection."""
        if not text:
            return {"entropy": 0, "normalized": 0, "assessment": "empty"}
        
        freq = Counter(text)
        total = len(text)
        entropy = -sum((count/total) * math.log2(count/total) for count in freq.values())
        max_entropy = math.log2(len(freq)) if len(freq) > 1 else 1
        normalized = entropy / max_entropy if max_entropy > 0 else 0
        
        if normalized < 0.3:
            assessment = "Low entropy — may contain repetitive padding"
        elif normalized > 0.9:
            assessment = "High entropy — may contain encoded/obfuscated content"
        else:
            assessment = "Normal entropy range"
        
        return {
            "entropy": round(entropy, 3),
            "normalized": round(normalized, 3),
            "assessment": assessment
        }
    
    def _get_risk_level(self, score: float) -> Dict:
        if score <= 20:
            return {"level": "SAFE", "color": "#10b981"}
        elif score <= 40:
            return {"level": "LOW", "color": "#34d399"}
        elif score <= 60:
            return {"level": "MEDIUM", "color": "#f59e0b"}
        elif score <= 80:
            return {"level": "HIGH", "color": "#f97316"}
        else:
            return {"level": "CRITICAL", "color": "#ef4444"}
