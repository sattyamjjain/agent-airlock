# EU Quality Jobs Act proposal: dismissal and discipline wait for a person

On 15 December 2026 the European Commission proposed a directive on working conditions, the
[Quality Jobs Act](https://employment-social-affairs.ec.europa.eu/news/commission-proposes-quality-jobs-act-strengthen-workers-rights-and-give-businesses-clearer-rules-2026-12-15_en)
(COM(2026) 1190 final, 2026/0400 (COD),
[PDF](https://employment-social-affairs.ec.europa.eu/document/download/2e4e1407-74c5-4b47-a36b-b5c86b7dbd83_en?filename=2026_Quality+Jobs+Act.pdf)).

**It is a proposal, not yet law.** The European Parliament and the Council have not adopted
it, its text may change, and a directive applies only once each Member State has put it into
national law. This page is not legal advice.

## What the proposal says

Article 4, "Human involvement in algorithmic management systems", paragraph 1 (page 22 of
the directive text, page 48 of the PDF):

> Member States shall ensure that any decision to terminate the employment contract or
> employment relationship or to impose significant disciplinary measures is not taken by an
> algorithmic management system but by a human being.

Article 4(2) gives workers, where employers use algorithmic management systems for decisions
that significantly affect them, the right

> (a) to obtain, upon request and without undue delay, an oral or written explanation from
> the employer for any such decision or output, including an indication of the main factors
> that influenced the decision or output, and to discuss the facts, circumstances and reasons
> having led to the decision or output with a person designated by the employer; and

and

> (b) to express their point of view, to contest such decision or output and have it
> reviewed without undue delay by a person designated by the employer.

Recital (8) (page 4 of the directive text, page 30 of the PDF) gives the reason:

> While algorithmic management systems can assist human managers and deliver useful input,
> such decisions require context-sensitive human judgment and should not be taken by the
> systems autonomously but should always be taken by a human being.

Quotes are copied from the PDF the Commission published on 15 December 2026 (sha256
`ba8d424be5c822554fa4d00728ecae8a91005d04e987a64fb736d7271f48250a`).

## What Airlock can do about it

An agent with HR tools can be kept from carrying out such a decision on its own word.
[`examples/hr_dismissal_escalation.py`](https://github.com/sattyamjjain/agent-airlock/blob/main/examples/hr_dismissal_escalation.py)
escalates `terminate_employee` and `issue_warning` (`SecurityPolicy.escalate_tools`) with a
reason that names Article 4(1). The approver the policy asks only queues the request for
HR. A person who approves records one approval of that exact call in a
`SQLiteApprovalLedger` (see [Approvals bound to the call](../guide/bound-approvals.md)),
and the agent's retry claims it.

[`tests/test_example_hr_dismissal_escalation.py`](https://github.com/sattyamjjain/agent-airlock/blob/main/tests/test_example_hr_dismissal_escalation.py)
holds it. CI runs it on every pull request.

## What the test shows

1. Neither tool runs when the agent calls it: each call is refused as
   `escalation_timeout`, and the review queue holds the request with the reason.
2. An approval of other arguments (a final warning where a written one was approved, another
   employee), of the other tool, or one that has expired, runs nothing.
3. An approved call runs once. The same call again is refused, and so is the second of two
   replicas sharing one ledger file.
4. The audit record of the call that ran names the ledger claim that admitted it.

## What it does not show

- That an employer meets the proposal. Article 4 is about decisions, not tool calls: a
  decision a model makes and a person rubber-stamps, or one carried out outside Airlock, is
  outside what the test can see.
- The explanation, discussion and review rights of Article 4(2), or anything else the
  proposal asks of employers (information and consultation, reviews of the systems, limits
  on data processing).
- Who the person approving is, or whether they had authority: the ledger records an
  approval of an exact call, not the approver's identity.
