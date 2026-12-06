# Installation

## Requirements

- Python 3.11 or higher
- pip, uv, or poetry

## Basic Installation

Install the core package:

=== "pip"
    ```bash
    pip install agent-airlock
    ```

=== "uv"
    ```bash
    uv add agent-airlock
    ```

=== "poetry"
    ```bash
    poetry add agent-airlock
    ```

## Optional Dependencies

Agent-Airlock supports optional features through extras:

### E2B Sandbox Support

For executing code in isolated Firecracker MicroVMs:

```bash
pip install agent-airlock[sandbox]
```

This installs:
- `e2b` and `e2b-code-interpreter` (`>=1.0,<3.0`) - E2B SDK
- `cloudpickle>=3.0` - Function serialization

!!! note "E2B API Key Required"
    You'll need an E2B API key. Set it via environment variable:
    ```bash
    export E2B_API_KEY="your-key-here"
    ```

### FastMCP Integration

For seamless integration with FastMCP servers:

```bash
pip install agent-airlock[mcp]
```

This installs:
- `mcp>=1.30.0,!=2.0.*,!=2.1.*` - MCP SDK (the floor is CVE-2026-116684: 1.10.0 to 1.29.x and 2.0 to 2.1 accept a bearer token issued for another resource server)
- `fastmcp>=2.0,<5.0` - FastMCP framework

### Full Installation

Install every runtime extra except `modal`, `bench`, `attested` and `crewai`, which are
installed by name. `crewai` is left out because every crewai release holds pydantic-ai
below 2.53.0, the release that fixes ten known pydantic-ai advisories; install
`agent-airlock[crewai]` on its own:

```bash
pip install agent-airlock[all]
```

### Development Installation

For contributing to Agent-Airlock:

```bash
git clone https://github.com/sattyamjjain/agent-airlock.git
cd agent-airlock
pip install -e ".[dev,all]"
```

This includes:
- pytest and coverage tools
- mypy for type checking
- ruff for linting/formatting
- bandit for security scanning

## Verify Installation

```python
import agent_airlock
print(agent_airlock.__version__)
```

Or test the decorator:

```python
from agent_airlock import Airlock

@Airlock()
def test_func(x: int) -> int:
    return x * 2

result = test_func(x=5)
print(result)  # 10
```

## Troubleshooting

### Import Errors

If you get import errors, ensure you have the correct Python version:

```bash
python --version  # Should be 3.11+
```

### E2B Connection Issues

If E2B sandbox fails to connect:

1. Verify your API key is set correctly
2. Check your network connection
3. Ensure you have the `[sandbox]` extra installed

### Type Checking Errors

Agent-Airlock ships its type hints (`py.typed`). If mypy complains about a third-party
package it imports, install that package's stubs, or skip untyped imports:

```bash
mypy your_code.py --ignore-missing-imports
```
