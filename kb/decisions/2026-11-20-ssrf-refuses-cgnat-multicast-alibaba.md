---
date: 2026-11-20
decided_by: Sattyam Jain (maintainer), work order for PR #514
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-11-20; PR #514 (0.10.36)
---
The SSRF egress guard refuses Alibaba Cloud's metadata address 100.100.100.200 (`deny_metadata`), the shared address space 100.64.0.0/10 (`deny_shared_address_cgnat`) and multicast (`deny_multicast`). `allow_internal_hosts` stays the escape hatch. `network._is_private_ip` agrees, so `NetworkPolicy(block_private_ips=True)` refuses 100.64.0.0/10 too. Scheme handling stays out of this change.

Why: the `@fdcasj_dfew/md-doc-mcp` malware (GHSA-m5xq-h2p4-962g) queries 100.100.100.200 at load, and Python's `ipaddress` calls that address neither private, global nor reserved, so no existing check caught it. Sattyam called scheme handling "a separate pending item".
