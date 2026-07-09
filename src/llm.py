"""Single shared model client — all agent roles use this one model (locked decision)."""

from __future__ import annotations

import os

from dotenv import load_dotenv
from langchain_groq import ChatGroq

import src.tracing  # noqa: F401  importing sets the LANGCHAIN_PROJECT default before any model call

load_dotenv()

MODEL_NAME = "openai/gpt-oss-120b"


def get_model(temperature: float = 0.0) -> ChatGroq:
    api_key = os.environ.get("GROQ_API_KEY")
    if not api_key:
        raise RuntimeError("GROQ_API_KEY not set — add it to .env (see .env.example)")
    return ChatGroq(model=MODEL_NAME, temperature=temperature, api_key=api_key)
