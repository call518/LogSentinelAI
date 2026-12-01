"""
LLM (Large Language Model) interface module
Handles initialization and interaction with different LLM providers
"""
import time
import os
import anthropic
from anthropic import transform_schema
import outlines
import openai
from google import genai

from .config import (
    LLM_PROVIDER,
    LLM_MODELS,
    LLM_API_HOSTS,
    LLM_TEMPERATURE,
    LLM_TOP_P,
    LLM_MAX_TOKENS,
    LLM_REASONING_EFFORT,
)
from .commons import setup_logger

logger = setup_logger("logsentinelai.llm")

def initialize_llm_model(llm_provider=None, llm_model_name=None):
    """
    Initialize LLM model

    Args:
        llm_provider: Choose from "ollama", "vllm", "openai", "gemini", "anthropic"
                      (default: use global LLM_PROVIDER)
        llm_model_name: Specific model name (default: use model from LLM_MODELS)

    Returns:
        initialized model object
    """
    # Use global configuration if not specified
    if llm_provider is None:
        llm_provider = LLM_PROVIDER
    if llm_model_name is None:
        llm_model_name = LLM_MODELS.get(llm_provider, "unknown")

    logger.info(f"Initializing LLM model: provider={llm_provider}, model={llm_model_name}")

    try:
        if llm_provider == "ollama":
            logger.debug("Creating Ollama client and model.")
            client = openai.OpenAI(
                base_url=LLM_API_HOSTS["ollama"],
                api_key="dummy"
            )
            model = outlines.from_openai(client, llm_model_name)
        elif llm_provider == "vllm":
            logger.debug("Creating vLLM client and model.")
            client = openai.OpenAI(
                base_url=LLM_API_HOSTS["vllm"],
                api_key="dummy"
            )
            model = outlines.from_openai(client, llm_model_name)
        elif llm_provider == "openai":
            logger.debug("Creating OpenAI client and model.")
            client = openai.OpenAI(
                base_url=LLM_API_HOSTS["openai"],
                api_key=os.getenv("OPENAI_API_KEY")
            )
            model = outlines.from_openai(client, llm_model_name)
        elif llm_provider == "gemini":
            logger.debug("Creating Gemini client and model.")
            client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))
            model = outlines.from_gemini(client, llm_model_name)
        elif llm_provider == "anthropic":
            logger.debug("Creating Anthropic client.")
            # outlines.from_anthropic() does not support structured output.
            # Return the Anthropic client directly; generate_with_model() handles
            # structured output via output_config.format (structured outputs).
            model = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))
        else:
            logger.error(f"Unsupported LLM provider: {llm_provider}")
            raise ValueError(
                "Unsupported LLM provider. Use 'ollama', 'vllm', 'openai', 'gemini', or 'anthropic'."
            )
        logger.info(f"LLM model initialized: provider={llm_provider}, model={llm_model_name}")
        return model
    except Exception as e:
        logger.exception(f"Failed to initialize LLM model: {e}")
        raise


ANTHROPIC_SYSTEM_PROMPT = (
    "You are a log analysis expert. Respond with a single JSON object that follows "
    "the required output schema. Populate every required field."
)


def anthropic_request_args(prompt: str, model_class, model_name: str, max_tokens: int,
                           effort: str = "") -> dict:
    """Build the messages.create() arguments for current Claude models.

    Structured outputs (output_config.format) constrain the answer to the analyzer's
    Pydantic schema - the same guarantee the Ollama path gets from Outlines. The SDK's
    transform_schema() adapts the Pydantic schema to what the API accepts (e.g. it moves
    numeric limits like 0.0-1.0 into the description; Pydantic still enforces them later).

    Replaces the old assistant prefill ('{') and temperature, which current Claude
    models reject with a 400 error. effort (low/medium/high/max) is sent only if set.
    """
    output_config: dict = {"format": {"type": "json_schema", "schema": transform_schema(model_class)}}
    if effort:
        output_config["effort"] = effort
    return {
        "model": model_name,
        "max_tokens": max_tokens,
        "system": ANTHROPIC_SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": prompt}],
        "output_config": output_config,
    }


def _generate_anthropic(client: anthropic.Anthropic, prompt: str, model_class, model_name: str, max_tokens: int) -> str:
    """
    Generate schema-constrained JSON with the Anthropic Messages API (structured outputs).

    Args:
        client: Anthropic client instance
        prompt: Input prompt
        model_class: Pydantic model class whose schema defines the output shape
        model_name: Anthropic model ID to use
        max_tokens: Maximum tokens for the response

    Returns:
        JSON string matching model_class schema
    """
    args = anthropic_request_args(prompt, model_class, model_name, max_tokens,
                                  effort=LLM_REASONING_EFFORT.get("anthropic", ""))
    response = client.messages.create(**args)

    # A declined or truncated answer is a failed chunk, not a verdict.
    if response.stop_reason == "refusal":
        category = getattr(getattr(response, "stop_details", None), "category", None)
        raise ValueError(f"Anthropic model declined the request (refusal, category={category})")
    if response.stop_reason == "max_tokens":
        raise ValueError(f"Anthropic response hit max_tokens={max_tokens} before the JSON was complete")

    # Current models may return thinking blocks first; the JSON is in the text block(s).
    text = "".join(block.text for block in response.content if block.type == "text")
    if not text.strip():
        raise ValueError("Anthropic response contained no text block")
    return text


def generate_with_model(model, prompt, model_class, llm_provider=None):
    """
    Generate response using LLM model with appropriate parameters

    Args:
        model: LLM model object (outlines model or anthropic.Anthropic client)
        prompt: Input prompt
        model_class: Pydantic model class for structured output
        llm_provider: LLM provider name (for parameter handling)

    Returns:
        Generated response as JSON string
    """
    provider = llm_provider or LLM_PROVIDER
    # 파일 로깅만: 콘솔 출력(print)은 그대로 유지
    logger.info(f"Generating response with provider={provider}")
    logger.debug(f"Prompt: {prompt}")

    max_tokens = LLM_MAX_TOKENS.get(provider, 8192)

    # Anthropic uses its own structured outputs (not outlines); handled separately.
    if provider == "anthropic":
        model_name = LLM_MODELS.get(provider, "claude-haiku-4-5-20251001")
        try:
            response = _generate_anthropic(model, prompt, model_class, model_name, max_tokens)
            logger.debug(f"Raw response: {response}")
            logger.info("Response generated and cleaned.")
            return response
        except Exception as e:
            print(f"❌ [LLM ERROR] Error during response generation: {e}")
            logger.exception(f"Error during response generation: {e}")
            raise

    # Each provider has its own max token limit (LLM_MAX_TOKENS is a per-provider dict).
    # Gemini uses max_output_tokens; all other providers use max_tokens.
    if provider == "gemini":
        generate_kwargs: dict = {"temperature": LLM_TEMPERATURE, "top_p": LLM_TOP_P, "max_output_tokens": max_tokens}
    else:
        generate_kwargs = {"temperature": LLM_TEMPERATURE, "top_p": LLM_TOP_P, "max_tokens": max_tokens}
        reasoning_effort = LLM_REASONING_EFFORT.get(provider, "")
        if reasoning_effort:
            generate_kwargs["reasoning_effort"] = reasoning_effort

    try:
        response = model(prompt, model_class, **generate_kwargs)
        logger.debug(f"Raw response: {response}")
        cleaned_response = str(response or "").strip()
        if not cleaned_response:
            model_name = LLM_MODELS.get(provider, "unknown")
            raise ValueError(
                f"LLM returned an empty response (provider={provider}, model={model_name})"
            )
        logger.info("Response generated and cleaned.")
        return cleaned_response
    except Exception as e:
        print(f"❌ [LLM ERROR] Error during response generation: {e}")
        logger.exception(f"Error during response generation: {e}")
        raise


def wait_on_failure(delay_seconds=30):
    """
    Wait for specified seconds when analysis fails to prevent rapid failed requests

    Args:
        delay_seconds: Number of seconds to wait (default: 30)
    """
    print(f"⏳ Waiting {delay_seconds} seconds before processing next chunk...")
    logger.warning(f"Waiting {delay_seconds} seconds before processing next chunk due to failure...")
    time.sleep(delay_seconds)
    print("Wait completed, continuing with next chunk.")
    logger.info("Wait completed, continuing with next chunk.")
