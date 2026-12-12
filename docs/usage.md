# Usage and limitations

## Configuration

engineering.json is a version 1 JSON object with checks and optional setup
arrays. Each entry has a unique name, argv (a list of arguments), relative cwd,
quick (boolean), and timeout in seconds (default 300, maximum 3600).
Use @python to select the running interpreter. The runner executes all
selected checks; there are no optional checks that silently pass.
Setup is opt-in, sequential and blocks checks on failure.

## Detection

Nested Python and Node projects are scanned to depth four, excluding common
dependency/build directories. Detection is heuristic: review proposed commands,
especially test scripts that may run in watch mode, workspace package managers,
Python extras, missing checks and setup dependencies. Python profiles use
declared tool names or configuration markers. No packages are installed by
bootstrap. The generated CI template targets Linux with Python 3.12 and Node 22;
configure actual runtime versions, services, pnpm/Yarn provisioning, and lockfile
strategy before enabling required checks. Windows native executables and common
npm/pnpm/Yarn JavaScript entry points are supported; arbitrary batch wrappers
are deliberately rejected.

## Trust and evidence

Only run trusted configurations and repository scripts. This runner is not a
sandbox; project code runs with your permissions. Do not put secrets in argv
or logs. Reports include check names, exit codes, durations, errors, commit,
dirty status and configuration hash; raw output remains in the terminal/CI.
A dirty worktree is not reproducible from its commit alone. Reports are not
tamper-proof and do not prove test completeness. Use protected branches and
human review for gate/test changes; installing a workflow does not configure
branch protection. Timeouts terminate the direct subprocess, not necessarily
all descendants. External services and production credentials must be isolated.

## Skills

Install into a directory your agent actually discovers, e.g. a supported global
or project skills directory. The toolkit does not change AGENTS.md or assume
a particular agent. Instruct your agent to use relevant skills and run the
project verification command. Existing files are preserved; updates require
explicit review and copying.

Inspect the plan with --list (and --setup if applicable) before executing it. The runner fails if engineering.json changes during verification; this detects accidental mutation, not adversarial tampering. Enable required status checks in GitHub only after reviewing the workflow and observing a successful run. Branch protection availability depends on your GitHub plan.
