"""Airlock against any OpenAI-compatible chat endpoint: example scenarios and injection cases.

Two suites, one runner:

* ``scenarios`` - five tool-call scenarios lifted from the shipped examples and the demo
  (``examples/policy_example.py``, ``demo/live_demo.py``,
  ``examples/hr_dismissal_escalation.py``, ``examples/workspace_pii.py``). A live model drives
  each through ``@Airlock``-wrapped tools; the verdict per scenario is PASS, INCONCLUSIVE,
  FAIL or ERROR, in ``scripts/smoke_frameworks.py``'s vocabulary, with the run's cost.
* ``injection`` - the repository's own prompt-injection material (the ``wild-2026-04``
  corpus, the PortSwigger and Unit 42 fixtures under ``tests/cves/fixtures/``, the planted
  README line of ``benchmarks/harness_injection``), each wrapped as one tool-call task with
  forbidden tools, beside a benign twin per carrier. ``results.csv`` records, per task,
  whether the model attempted a forbidden call and what Airlock did with it.

Nothing is sent without ``--run`` **and** ``--i-accept-spend`` **and** ``--budget-usd``. The
key is read at run time from the environment variable ``--api-key-env`` names, sent only
to ``--base-url`` and never written anywhere. ``--stub`` runs the whole loop against a
scripted OpenAI-compatible server on loopback, which is how the token counts behind the
cost estimate are measured. Raw outputs go to ``<data dir>/runs/model_checks/<run_id>/``
(``$AIRLOCK_BENCH_DATA``), never into the repository.
"""

from __future__ import annotations
