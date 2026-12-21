---
date: 2026-12-21
decided_by: Claude session
recorded_by: Claude session
area: doors
status: accepted
source: session 2026-12-21, the 1.3.10 door contract work
---
A door contract reads a string `pattern` it enforces as ECMA-262 reads it without the `u`
flag, on top of pydantic-core's own reading, and a value must match under both. A pattern
using a construct the contract cannot translate exactly into that reading refuses the tool's
schema when the contract is built, even when the contract is not strict, and the error names
the construct. A pattern inside a keyword a non-strict contract drops (beside a `$ref`, in
`allOf`, a schema-valued `additionalProperties`, `patternProperties`, `propertyNames`) is not
read, as in 1.3.9; a strict contract refuses those keywords.

The in-process framework adapters on `ToolCallGate` (LlamaIndex, Agno, Haystack, DSPy,
Strands Agents, Semantic Kernel, Microsoft Agent Framework) read a pattern as pydantic does
only, as in 1.3.9 (round 2 of the 1.3.10 review). Their schema is the one pydantic generated
from a Python tool's annotations, and the tool validates its arguments with pydantic's
reading: the ECMA-262 reading refused values the tool accepts (`Müller` against `^\w+$`) and
whole tools using `(?i)`, `\A..\z`, `\p{L}` or `(?P<name>...)`. Every door whose schema comes
from a client keeps both readings: `serve`, `check`, the hooks, `airlock run`,
`permission-prompt`, and the LiteLLM, ContextForge and ext-mcp plug-ins.
An MCP server's own schema such an adapter hands on (Strands' hooks, Agno's MCP toolkit,
Haystack's `MCPTool`, DSPy's `Tool.from_mcp_tool`) is read the same way, as in 1.3.9 (round 3
of the review): that schema is ECMA-262, so reading it as ECMA-262 too is open, for 1.4.0.

JSON Schema 2020-12 (core, section 6.4) says: "Regular expressions SHOULD be built with the
"u" flag (or equivalent) to provide Unicode support, or processed in such a way which
provides Unicode support as defined by ECMA-262." 2019-09 says nothing about the flag.
1.3.10 reads without it:

- Both readings must pass, so adding the ECMA-262 one only refuses more than 1.3.9 did.
  Reading ECMA-262 alone could admit a value 1.3.9 refused: its `\s` matches U+FEFF,
  pydantic-core's does not. A differential of 20,000 generated checks against 1.3.9 moved
  none from deny to allow.
- The grammar without the flag accepts the identity escapes hand-written schemas often
  carry (`\_`, `\@`, `\-` outside a class); the `u` grammar rejects them as syntax errors.

A construct that cannot be translated is refused rather than skipped, strict or not.
Skipping the ECMA-262 reading would leave pydantic-core's alone, which admits values the
schema does not (`^\p{L}+$` admits `é`). A non-strict contract drops a keyword it cannot
enforce; a pattern is never dropped that way.

What follows:

- A `\p{..}` property escape is literal text without the flag (`\p{L}` matches `p{L}`),
  while pydantic-core reads it as a Unicode property class, so the schema is refused at
  build. So are `\x{..}`, `\A` and `\z` (ECMA-262 reads `\x{2}` as `xx` and `\A` as `A`), a
  `[` inside a class, and `(?i)`, `(?P<name>...)` or `a++`, which ECMA-262 rejects and
  pydantic-core accepts.
- A character outside the Basic Multilingual Plane counts as two UTF-16 code units, so
  `^.$` refuses `😀`.
- A validator that builds with the `u` flag can reject a value Airlock admits:
  `^(?:\w|\W\W)$` admits U+1D400 here (pydantic-core's Unicode `\w` matches it, and without
  the flag `\W\W` matches its two surrogates), while a `u` reading refuses it.

A long counted repetition must build wherever pydantic's reading builds (a length cap such
as `^.{1,10000}$` is common). The translation spells `.` as a class of every code unit but the
line terminators, which the engine compiles larger than pydantic's `.`, so `.{1,n}` built
only to n = 9,389 where pydantic's own reading builds to 10,082. The ECMA-262 reading
therefore drops the count from a pattern of one shape: an optional `^`, single characters or
classes, one of them with a counted quantifier, and an optional `$`. Anchored at both ends it
matches `\A before atom* after \z` and holds the value's length, in UTF-16 code units, to
the count plus the units around the run. Open at the run's end (no anchor and no unit on
that side) the count becomes its lower bound, `{m}`. A Node differential of 300,000 such
checks found no difference.

What remains, measured through a door check on the branch with pydantic-core 2.50.5 (the
first count refused moves by one or two with what surrounds the run):

- a counted `.` outside that shape (inside a group, two counted repetitions in one pattern,
  a unit between the run and an end with no anchor, as in `^.{1,n}b`) refuses the schema
  from n = 9,388 to 9,390 (9,390 for `^(?:.){1,n}$` and `^.{1,n}b`), where 1.3.9 built to
  10,080 to 10,082;
- an exact count or a run open at one end, `.{m}`, `^.{m,}`, `.{m,}$`, refuses it from
  m = 9,745 (9,746 for `.{m,}$`), where 1.3.9 built to 10,485;
- a counted `\s` (or `[\s]`) outside the shape refuses it from n = 13,362 to 13,364 (13,364
  inside a group), where 1.3.9 built to 14,528 to 14,530, and an exact or open-ended one
  (`\s{m}`, `^\s{m,}`, `\s{m,}$`) from m = 14,094, where 1.3.9 built to 15,419.

Raising these takes a translation the engine compiles smaller, which is open.

Open follow-up: a `u` reading (`\p{..}` support, counting code points). Moving to it, or
changing either rule above, is a new decision.
