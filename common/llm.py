"""Azure OpenAI model factory. No keys in code: managed identity / az login.

Returns None when the LLM is disabled or not configured; every agent then runs in
deterministic mode (static-analysis evidence + knowledge-base templates).
"""

from __future__ import annotations

import os
from functools import lru_cache

from common.config import get_settings
from common.telemetry import llm_callbacks


def _token_provider():
    from azure.identity import DefaultAzureCredential, get_bearer_token_provider

    return get_bearer_token_provider(DefaultAzureCredential(), "https://cognitiveservices.azure.com/.default")


@lru_cache
def get_chat_model(temperature: float = 0.0):
    s = get_settings()
    if not s.llm_enabled or not s.aoai_endpoint:
        return None
    from langchain_openai import AzureChatOpenAI

    # Reasoning models (gpt-5*, o1/o3/o4) reject a custom temperature: leave it at the default
    name = s.chat_deployment.lower()
    reasoning = name.startswith(("gpt-5", "o1", "o3", "o4")) or os.environ.get("REASONING_MODEL") == "1"
    return AzureChatOpenAI(
        azure_endpoint=s.aoai_endpoint,
        azure_deployment=s.chat_deployment,
        api_version=s.aoai_api_version,
        azure_ad_token_provider=_token_provider(),
        temperature=None if reasoning else temperature,
        timeout=120 if reasoning else 60,
        max_retries=3,  # backoff on 429s
        callbacks=llm_callbacks(s.chat_deployment),  # tokens + latency -> Prometheus and App Insights
    )


@lru_cache
def get_embeddings():
    s = get_settings()
    if not s.aoai_endpoint:
        return None
    from langchain_openai import AzureOpenAIEmbeddings

    return AzureOpenAIEmbeddings(
        azure_endpoint=s.aoai_endpoint,
        azure_deployment=s.embed_deployment,
        api_version=s.aoai_api_version,
        azure_ad_token_provider=_token_provider(),
    )
