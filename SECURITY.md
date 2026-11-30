# Security policy

This public repository contains scanner source code only. Never commit JARs,
archives, Supabase exports, signed URLs, personal data, access tokens, or
`.env` files.

The only supported workflow trigger is `workflow_dispatch`. Do not add
`pull_request`, `pull_request_target`, `push`, `issue_comment`, or other
untrusted event triggers to the scanning workflow. Secrets must never be
passed through workflow inputs, job outputs, artifacts, or cache entries.

The worker token is accepted only by the two private Edge Function worker
routes. Rotate it in both GitHub Actions Secrets and Supabase Edge Function
Secrets if it may have been exposed. The GitHub fine-grained token used by
Supabase must be scoped to this repository only, with Actions read/write.

Protect the `main` branch against direct pushes and require pull requests for workflow changes. Require a second trusted maintainer approval where one is available; otherwise review the diff carefully before merging your own change.
Use only pinned action commit SHAs; do not introduce third-party actions without
an explicit security review.

Report security issues privately to the NEKRONEX maintainer instead of opening
an issue containing credentials or private file details.
