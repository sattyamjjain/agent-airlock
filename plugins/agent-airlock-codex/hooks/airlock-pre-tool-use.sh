#!/bin/sh
# agent-airlock's pre-tool-use hook launcher. Usage: airlock-pre-tool-use.sh HOST
#
# Reads the coding agent's hook payload on stdin and hands it, unread, to
#   airlock-hook --host HOST   when AIRLOCK_SERVE_URL is set (asks airlock serve; the
#                              client imports nothing from agent_airlock), else
#   airlock hook --host HOST   (asks serve too when AIRLOCK_SERVE_URL is set, otherwise
#                              decides in-process under AIRLOCK_POLICY_FILE).
# Every failure here exits 2, which each supported host reads as a block: on Codex and
# Gemini any other non-zero exit lets the call run.
# Copies of this file in other plugin directories are byte-identical (a test checks).

host="${1:-}"

refuse() {
    message="AIRLOCK_BLOCK: $1, so the call is refused."
    case "$host" in
        copilot) printf '{"permissionDecision": "deny", "permissionDecisionReason": "%s"}' "$message" ;;
        cursor) printf '{"permission": "deny", "user_message": "%s", "agent_message": "%s"}' "$message" "$message" ;;
    esac
    printf '%s\n' "$message" >&2
    exit 2
}

case "$host" in
    claude-code | codex | copilot | cursor | gemini) ;;
    *) refuse "the Airlock hook was started without a host it knows" ;;
esac

# Claude Code passes plugin options as CLAUDE_PLUGIN_OPTION_<KEY>.
if [ -z "${AIRLOCK_SERVE_URL:-}" ] && [ -n "${CLAUDE_PLUGIN_OPTION_SERVE_URL:-}" ]; then
    AIRLOCK_SERVE_URL="$CLAUDE_PLUGIN_OPTION_SERVE_URL"
    export AIRLOCK_SERVE_URL
fi
if [ -z "${AIRLOCK_SERVE_TOKEN_FILE:-}" ] && [ -n "${CLAUDE_PLUGIN_OPTION_TOKEN_FILE:-}" ]; then
    AIRLOCK_SERVE_TOKEN_FILE="$CLAUDE_PLUGIN_OPTION_TOKEN_FILE"
    export AIRLOCK_SERVE_TOKEN_FILE
fi
if [ -z "${AIRLOCK_POLICY_FILE:-}" ] && [ -n "${CLAUDE_PLUGIN_OPTION_POLICY_FILE:-}" ]; then
    AIRLOCK_POLICY_FILE="$CLAUDE_PLUGIN_OPTION_POLICY_FILE"
    export AIRLOCK_POLICY_FILE
fi

if [ -n "${AIRLOCK_SERVE_URL:-}" ] && command -v airlock-hook >/dev/null 2>&1; then
    exec airlock-hook --host "$host"
fi
if command -v airlock >/dev/null 2>&1; then
    exec airlock hook --host "$host"
fi
refuse "agent-airlock is not installed where this hook runs (pip install agent-airlock)"
