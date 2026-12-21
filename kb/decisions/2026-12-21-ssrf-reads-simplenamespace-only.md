---
date: 2026-12-21
decided_by: Claude session
recorded_by: Claude session
area: argument-value-gates
status: accepted
source: session 2026-12-21, the 1.3.10 SSRF guard work
---
`SSRFEgressGuard.check` reads the attributes of a `SimpleNamespace`, that class exactly
(`type(value) is SimpleNamespace`), through its instance `__dict__`, and of no other object. A
subclass of it, an instance of another class, a `__slots__` object, a logger, a connection or
a client stays unread, as in 1.3.9. A namespace that holds itself is refused as unreadable.

Why: model JSON cannot produce an object, so an object among a call's arguments comes from
the host. A first version read every object's `__dict__` and `__slots__`, and refused calls
1.3.9 admitted for what the host had set: a named `logging.Logger` (a cycle through its
manager), an `httpx.Client` whose base URL is loopback or private, a tree with parent links.
A `SimpleNamespace` is a bag of values a host may build from a model's arguments, so it is
read. A subclass is a class of the host's own: a first version read subclasses and their
slots, and a review found its `__dict__` and slot handling could be steered, so the reading
stays with the one class whose layout is known. Reading other objects is 1.4.0's
plain-object work.
