# 🛡️ PromptArmor - Prompt Injection Defense & Testing Toolkit

[![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0-green.svg)](https://flask.palletsprojects.com)

> **Detect, classify, and defend against prompt injection attacks on LLM-powered applications.**

## 🎯 Problem It Solves

Prompt injection is the #1 security risk for LLM applications (OWASP Top 10 for LLMs). PromptArmor:
- **Detects** 8 categories of injection techniques with scoring
- **Classifies** attack severity and provides matched evidence
- **Defends** with actionable defense recommendations
- **Hardens** system prompts with security wrappers

## 🚀 Features

- **8 Detection Categories**: Direct Override, Role Manipulation, Data Extraction, Encoding Bypass, Context Manipulation, Privilege Escalation, Output Control, Indirect Injection
- **Entropy Analysis**: Detects encoded/obfuscated content
- **Structural Analysis**: Identifies anomalous input patterns
- **Prompt Hardening**: Automatically adds defensive layers to system prompts
- **Batch Detection**: Test multiple inputs simultaneously

## 📦 Installation

```bash
git clone https://github.com/IncineratorR/prompt-armor.git
cd prompt-armor
pip install -r requirements.txt
python app.py
```

Open `http://localhost:5004`

## 📄 License

MIT License
