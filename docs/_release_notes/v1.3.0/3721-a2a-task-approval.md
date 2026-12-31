---
title: An approval can be for one A2A task
kind: added
issue: 3721
---

An agent that waits for a person's approval while it works on an Agent2Agent
(A2A) task can name the task in its transaction, as the detail `a2a_task_id`.
The person sees it, and the approval is for that task only. The
`authorization_pending` answer then says where the person answers, how long
they have and how long to wait before asking again. Nothing changes for a
request that names no task. See
[An approval for an A2A task](agent-approvals.md#an-approval-for-an-a2a-task).
