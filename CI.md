# CI for contributors

FNCache runs pull request validation on ephemeral GitHub-hosted Ubuntu runners. Contributors do not need to provide a server, Kubernetes cluster, cloud account, registry credentials, or GitHub Actions secrets to open a pull request. GitHub-hosted runners are free for public repositories; see [GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).

## Blocking pull request checks

The `FNCache CI` workflow runs for pull requests and merge queue entries. Its stable summary job is named **CI Gate**. Use `CI Gate` as the required status check in branch protection; it fails unless every check below succeeds, including when a check is skipped, cancelled, or returns an unexpected result.

| Check | What it validates |
| --- | --- |
| Go formatting | `gofmt` formatting |
| Go static checks | Module tidiness and `go vet` |
| Go tests | Go tests with race detection; publishes a coverage summary and profile |
| Go build | Builds all Go packages |
| BPF build and ABI test | Builds the BPF datapath and runs the ABI test |
| BPF behavior tests | Runs BPF behavior and fault-injection tests on the hosted runner |
| Workflow lint | Checks GitHub Actions workflows with actionlint |
| Helm chart validation | Runs Helm lint and chart template assertions |
| Docker image build | Builds the runtime image for `linux/amd64` without pushing it |

The workflow runs on `pull_request` and `merge_group`, so the same `CI Gate` status is available for an individual PR and for the merge queue. Each job checks out the event's `${{ github.sha }}`. The gate summary includes the result of each required check to help locate failures.

## Fork pull requests and permissions

The CI and security validation workflows use the regular `pull_request` event. They do not consume maintainer-provided secrets or check out PR code with `pull_request_target`. CI grants `contents: read`; jobs check out the event SHA and run on GitHub-hosted runners. CodeQL requests `security-events: write` to upload results; GitHub downgrades this permission to read-only for fork PRs. Fork contributors do not need to add credentials to their fork or share credentials with maintainers.

Two separate repository automation workflows use `pull_request_target` to enable auto-merge for eligible PRs and close linked issues after a merge. They use the repository-provided `GITHUB_TOKEN` with workflow-scoped permissions to update GitHub metadata. They do not check out or execute the PR's source tree. This event is not used to run PR validation.

The security workflow is informational and is not part of `CI Gate`:

- `govulncheck` scans Go dependencies.
- CodeQL analyzes Go code.
- Dependency review runs only for same-repository PRs because GitHub's dependency-review API does not accept fork-head comparisons.

These checks can report findings or operational errors separately from the blocking gate.

## M2 privileged integration tests

M2 runs manually or on a nightly schedule, not for every PR and not as a blocking PR check. It uses an ephemeral `ubuntu-24.04` GitHub-hosted runner and preflights the kernel, BPF toolchain, capabilities, and network namespace support before running privileged BPF, TC, and network namespace tests.

The workflow has explicit timeouts and uploads preflight, test, and diagnostic logs as an artifact for 14 days. On failure, its summary points to the triage owners, `@areniya` and `@Lcos-000`. A contributor does not need a privileged host to submit a PR; changes involving these areas should still follow the isolated-VM guidance in [CONTRIBUTING.md](CONTRIBUTING.md).

Two-node K3s/Flannel tests and the deeper M4/M5 fault tests are not required for PRs at this stage. The project does not require self-hosted runners, paid cloud machines, or dedicated Kubernetes clusters.

## Release validation

Release validation starts when a version tag is pushed. The workflow validates the tag and Helm chart, builds an image archive, then validates the image metadata and digest plus the packaged chart version and rendered image reference. Publishing depends on validation of these artifacts; only the publish job has `packages: write` permission. Pull request builds do not push images or charts.

## What to do as a contributor

1. Open a PR from a branch; the blocking checks start automatically.
2. Run the relevant local checks described in [CONTRIBUTING.md](CONTRIBUTING.md) when your development environment supports them.
3. In the PR template, list the commands you ran and explain any checks you could not run.
4. If `CI Gate` fails, open the failed child job and its step output. The gate summary lists every required job and result.
