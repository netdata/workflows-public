# workflows-public

Enterprise ruleset launcher: `.github/workflows/secret-scan.yml` runs for `pull_request_target` and `merge_group`. The helper is loaded from `netdata/workflows-public` at the running workflow's commit, never from the PR. Policy comes from `netdata/workflows-private` on `master`.

## Scan scope

- Scans the PR's own commits (`base..head`), including additions later removed. Every merge, including octopus merges, is compared only with its first parent (`--diff-merges=first-parent --no-renames`).
- Also scans every added/modified final file and each changed PR-commit version in full, including renamed files. This covers secrets split across commits, PEM bodies inserted into existing frames, unusual filenames, and binary diff attributes, even when later removed.
- Both scans suppress the same rule + secret value already present in that file at the merge base, following Git-detected rename sources. For a merge commit, a match in any non-first parent outside the API PR commit set also counts as old base content; PR-side parents never supply this extra baseline. Line numbers do not affect the baseline.
- Not scanned: target-branch history and commits outside the PR range; archive contents; Git LFS file contents (only pointer files are scanned); submodule contents; commit messages and PR text; file and directory names; commit author/committer identity; non-UTF-8/UTF-16 encoded text where the rules do not match. Existing base secrets never require rewriting base history. Deleted final files have no final-content scan; their PR commits are still scanned.
- No PR checkout, build, installation or execution. Complete blobs are placed under opaque ASCII names in temporary synthetic root commits, with suffixes required by central path rules preserved. Gitleaks commit mode forces text, including files with binary magic; no directory-mode scan is used. Symlinks are scanned as their target text, never followed. PR config, ignore files and inline `gitleaks:allow` cannot suppress findings.
- Uses the paginated read-only compare API to select exactly `base..head` commit IDs (for both events), and its merge-base SHA for PRs; merge groups use `merge_group.base_sha`. Ignores the API file list. Fetches only selected commits, their immediate parent objects and the baseline with `--depth=1 --filter=blob:none --no-tags`, then bulk-fetches needed blob OIDs in batches of 500 before patch generation, rename detection or scanning. It never deepens merge-parent ancestry or computes merge bases for individual merges.
- Before scanning, the local `--no-walk` set is checked against the API-provided commit set; this catches a local traversal mismatch, not an incorrect but self-consistent API list. Gitleaks receives no Git auth header, has lazy fetching disabled, and cannot use fetch protocols.
- The limit is 4,096 distinct requested source commit SHAs in total: API PR commits, baseline, head and immediate parents, counted once each; synthetic scan commits do not count. Therefore at most 4,095 PR commits fit, and extra parents can lower that number. Exceeding the total limit, missing objects, unsupported filtering, scanner warnings/errors and malformed exceptions fail closed; there is no full-history fallback. Compare requests and explicit Git fetches get up to three attempts, with a 60-second API socket timeout, a 60-second process timeout per Git fetch and 0.25/0.5-second retry delays; the workflow still has a 15-minute overall timeout.
- Exit **0**: clean; **1**: new secrets; **2**: scan incomplete. Logs and summaries contain metadata only, with JSON-escaped paths. Unredacted reports and diagnostics have mode 600 inside a private runner directory and are removed in `finally`, including on SIGTERM/SIGINT. They are never uploaded.

A stale PR merge base can suppress a secret that the base branch removed after branching, allowing the PR to reintroduce it. The merge queue is the backstop: its scan uses the merge-group base tip.

## Exceptions

Add the ready-to-paste `sha256:<hex>  # comment` line from the failed job summary to `gitleaks/exceptions/<owner>/<repo>.gitleaksignore` in the policy repository (lowercase names). It binds repository + rule + path + secret value; another value or repository is unaffected. Filename-only findings without a secret value use the SHA-256 of the complete blob as their value identity. Malformed entries fail the scan. Use exceptions for false positives; rotate real credentials. The central `gitleaks/.gitleaksignore` is retained but not read.

## Manual prerequisites

- `workflows-public` must stay public: launcher checkout uses the default repository-scoped token, including for runs in the other org.
- GitHub App with Contents read-only, installed only on `netdata/workflows-private`. Client ID: `Iv23liCxqwxtOt1J0pDD`.
- `ND_SECRET_SCANNER_KEY` as both an **Actions org secret** and a **Dependabot org secret**, available to the target repositories in **both orgs**.
- `cloud-sre` has **Write** access to both workflow repositories so CODEOWNERS review applies. Protect both repositories' default branches with required code-owner review and restrictions on direct pushes.
- Enterprise ruleset requires this workflow on every PR to each default branch; allow its `pull_request_target` event through the Actions event policy for public repositories.
- A PR retargeted to the default branch gets no run until its next push: the default `pull_request_target` types exclude `edited`.
- Emergency switch: set the enforcing enterprise ruleset to **Evaluate** or **Disabled** while investigating a scanner outage; restore enforcement after validation.
- Merge the private policy changes first. Validate fork, Dependabot, merge queue and cross-org runs on GitHub before enforcement; local tests do not establish platform secret availability or required-workflow context behavior.

The maintainers keep the offline regression suite outside the repository.
