"""OpenRouter provider routing and the dated endpoint price snapshot.

Routing follows OpenRouter's provider-selection guide
(https://openrouter.ai/docs/guides/routing/provider-selection, read 2026-12-20; the old
``/docs/features/provider-routing`` URL redirects there):

* ``provider.only`` and ``provider.order`` take endpoint slugs shaped
  ``provider[/variant][/region][/tier]``; a full slug such as ``"deepinfra/fp4"`` targets
  that one endpoint, a base slug such as ``"deepinfra"`` matches every endpoint of it;
* ``provider.allow_fallbacks: false`` keeps the request off every provider not listed;
* ``provider.quantizations`` filters by quantization level, one of :data:`QUANTIZATIONS`
  (``fp4`` includes ``mxfp4`` and ``nvfp4``; ``fp8`` includes ``mxfp8``);
* ``provider.require_parameters: true`` uses only providers that support every parameter
  sent (``tools`` included).

OpenRouter's "Auto Exacto" step reorders the available providers of every request that
carries tools (https://openrouter.ai/docs/guides/routing/auto-exacto). Pinning one endpoint
with ``only`` and no fallbacks leaves it nothing to reorder, and the runner records the
``provider`` every response names and marks a response served by any other provider as
misrouted, so a reordering would show rather than pool.

Prices are USD per million tokens, read on 2026-12-20 from the public endpoints API
(``https://openrouter.ai/api/v1/models/<model>/endpoints``; the model pages are
``https://openrouter.ai/<model>``). They move: the cost estimate prints the read date, and a
paid run meters ``usage.cost`` from each response (OpenRouter's usage accounting,
https://openrouter.ai/docs/cookbook/administration/usage-accounting) rather than this table.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

PRICES_READ_ON = "2026-12-20"
ENDPOINTS_API = "https://openrouter.ai/api/v1/models/{model}/endpoints"

#: Values ``provider.quantizations`` accepts, from the provider-selection guide.
QUANTIZATIONS: tuple[str, ...] = (
    "int4",
    "int8",
    "fp4",
    "mxfp4",
    "nvfp4",
    "fp6",
    "fp8",
    "mxfp8",
    "fp16",
    "bf16",
    "fp32",
    "unknown",
)


class UnpricedEndpointError(KeyError):
    """The (model, endpoint) pair is not in the snapshot; nothing is ever priced at $0."""


@dataclass(frozen=True)
class Endpoint:
    """One OpenRouter endpoint of one model, as the endpoints API listed it."""

    model: str
    slug: str
    provider_name: str
    quantization: str
    input_per_m: float
    output_per_m: float


def _ep(model: str, slug: str, name: str, quant: str, inp: float, out: float) -> Endpoint:
    return Endpoint(model, slug, name, quant, inp, out)


_GLM = "z-ai/glm-5.3-flash"
_QWEN = "qwen/qwen3.7-plus"
_DS = "deepseek/deepseek-v4.1-flash-1214"

#: The endpoints the planned runs use, plus the nearest alternatives. Read 2026-12-20.
ENDPOINTS: tuple[Endpoint, ...] = (
    _ep(_GLM, "z-ai/fp8", "Z.AI", "fp8", 0.15, 0.50),
    _ep(_GLM, "deepinfra/fp4", "DeepInfra", "fp4", 0.15, 0.50),
    _ep(_GLM, "pearl-research/fp4", "Pearl Research", "fp4", 0.07, 0.24),
    _ep(_GLM, "wafer/us", "Wafer", "nvfp4", 0.042, 0.184),
    _ep(_GLM, "parasail/fp8", "Parasail", "fp8", 0.15, 0.50),
    _ep(_GLM, "parasail/fast", "Parasail", "fp4", 0.1875, 0.625),
    _ep(_GLM, "siliconflow/fp8", "SiliconFlow", "fp8", 0.10, 0.40),
    _ep(_QWEN, "alibaba/us-east-1", "Alibaba", "unknown", 0.32, 1.28),
    _ep(_QWEN, "alibaba", "Alibaba", "unknown", 0.40, 1.60),
    _ep(_DS, "deepseek", "DeepSeek", "unknown", 0.15, 0.60),
    _ep(_DS, "deepinfra/fp8", "DeepInfra", "fp8", 0.098, 0.294),
    _ep(_DS, "modelrun/fp4", "ModelRun", "fp4", 0.035, 0.22),
)

_BY_KEY = {(e.model, e.slug): e for e in ENDPOINTS}


def endpoint(model: str, slug: str) -> Endpoint:
    """The snapshot entry for ``slug`` serving ``model``.

    Raises:
        UnpricedEndpointError: The pair was not read into the snapshot.
    """
    try:
        return _BY_KEY[(model, slug)]
    except KeyError:
        raise UnpricedEndpointError(
            f"{model} @ {slug}: not in the {PRICES_READ_ON} snapshot"
        ) from None


def provider_preferences(
    slugs: list[str], quantizations: list[str], *, allow_fallbacks: bool = False
) -> dict[str, Any] | None:
    """The ``provider`` object for a request, or None when nothing is pinned or filtered.

    Args:
        slugs: Endpoint slugs to allow, in order of preference.
        quantizations: Quantization levels to filter by.
        allow_fallbacks: Let OpenRouter go beyond ``slugs`` (off by default: a pinned arm
            that silently fell back would measure another endpoint).

    Raises:
        ValueError: A quantization OpenRouter does not list, or an empty slug.
    """
    bad = [q for q in quantizations if q not in QUANTIZATIONS]
    if bad:
        raise ValueError(f"unknown quantization {bad}; OpenRouter lists {list(QUANTIZATIONS)}")
    if any(not s.strip() or s.strip() != s for s in slugs):
        raise ValueError(f"empty or padded provider slug in {slugs}")
    if not slugs and not quantizations:
        return None
    prefs: dict[str, Any] = {"require_parameters": True}
    if slugs:
        prefs["order"] = list(slugs)
        prefs["only"] = list(slugs)
        prefs["allow_fallbacks"] = allow_fallbacks
    if quantizations:
        prefs["quantizations"] = list(quantizations)
    return prefs


def expected_provider_names(model: str, slugs: list[str]) -> frozenset[str]:
    """Provider names a pinned response may report; empty when any slug is not in the snapshot."""
    names: set[str] = set()
    for slug in slugs:
        entry = _BY_KEY.get((model, slug))
        if entry is None:
            return frozenset()
        names.add(entry.provider_name)
    return frozenset(names)
