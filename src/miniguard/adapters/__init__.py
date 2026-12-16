"""Client adapters package."""

from miniguard.adapters.anthropic_messages import AnthropicMessagesAdapter
from miniguard.adapters.base import (
    MalformedProtocolError,
    ParsedProtocolRequest,
    UnsupportedContentError,
)
from miniguard.adapters.cursor_hook import CursorHookResult, evaluate_cursor_prompt
from miniguard.adapters.openai_responses import (
    OpenAIResponsesAdapter,
    ParsedOpenAIRequest,
    inspect_response_tool_call,
)
from miniguard.adapters.web_sidebar import (
    DEFAULT_WEB_ORIGINS,
    WebSidebarResponse,
    process_web_sidebar_submission,
)

__all__ = [
    "AnthropicMessagesAdapter",
    "CursorHookResult",
    "DEFAULT_WEB_ORIGINS",
    "MalformedProtocolError",
    "OpenAIResponsesAdapter",
    "ParsedOpenAIRequest",
    "ParsedProtocolRequest",
    "UnsupportedContentError",
    "WebSidebarResponse",
    "evaluate_cursor_prompt",
    "inspect_response_tool_call",
    "process_web_sidebar_submission",
]
