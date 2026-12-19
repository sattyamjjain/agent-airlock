"""agent-airlock beside Microsoft's Agent Governance Toolkit, both run on this host.

Deterministic and model-free. Part (a) sends the same pre-registered corpus through each
project's quick-start and strict configurations, part (b) times one benign call behind
each, and part (c) is a capability matrix of cells that were run here or that the
toolkit's own documentation states. See ``benchmarks/vs_agt/RESULTS.md``.
"""

from __future__ import annotations
