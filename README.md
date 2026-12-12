# CTI Release Workbench

An analyst preparing a threat report for a partner has two decisions to make. Which details does the partner need, and what else could the partner infer from the release? A domain such as `amber.example` can help a partner block a threat. The same report can identify the workstation that observed it. Even a substituted workstation name can link two reports if the same token appears in both.

This Python research prototype explores a **field- and task-specific method for choosing a sanitisation strategy**. An analyst declares the recipient, release scope and intended task, previews the changes to a synthetic STIX 2.1 bundle, and approves the exact bytes to export. A separate research workflow compares the strategies on the same inputs.

![Synthetic D01 preview showing two workstation names redacted while the blocking domain remains available](examples/release-preview.png)

**Reading the preview.** The partner only needs to block a domain. The original and candidate columns show both mentions of the workstation removed, while `amber.example` remains available. No real incident data appears in this example.

**Why the task matters.** A repeated token lets a partner tell that two reports involve the same workstation. The [release policy test](tests/test_conditions.py#L76-L88) checks that the workbench withholds that link for blocking and permits it for same-host correlation. It also checks that changing the recipient or release scope changes the token.

[Verification runs](https://github.com/afc96/cti-release-workbench/actions/workflows/verify.yml) · [Development pilot](evidence/M3-pilot-summary.json) · [Research status](#research-status-and-roadmap)

## Try the example

The built-in case contains this fictional observation:

> Sensor ws01.ops.test observed a callback to amber.example. The triage note also names ws01.ops.test.

For a partner tasked with blocking the domain, **C1 · Redact** produces:

> Sensor [redacted] observed a callback to amber.example. The triage note also names [redacted].

Inspect the [source bundle](fixtures/inputs/d01.json), [complete generated output](examples/d01-redacted.json) and [blocking-task score](examples/d01-score.json).

## Install and run

From the repository root, use Python 3.13 and Node.js 24 with npm. These commands use a macOS or Linux shell.

```sh
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.lock
npm --prefix web ci
npm --prefix web run build
export PYTHONPATH=src
python -m cti_workbench serve
```

Open **http://127.0.0.1:8731**. Choose **Load synthetic case → Continue to purpose**. Keep the example recipient and scope, select **Blocking only** and **C1 · Redact**, then click **Generate preview**. **Reveal originals locally** shows the two changed spans. Follow **See evidence → Continue to release → Approve candidate → Export approved file**. Changing the input or release settings requires a fresh approval.

To see how purpose changes the decision, import the [linked bundle](fixtures/inputs/m2-linked.json), enter a recipient and scope, and preview **C3 · Scoped token**. Under **Blocking only**, repeated tokens cause the workbench to withhold the candidate. Switch to **Same-host correlation** and generate a new preview to review the links permitted for that task.

## Architecture

```mermaid
flowchart TD
    UI["Analyst browser · React and TypeScript"] --> API["Local FastAPI service"]
    API --> Engine["Python · STIX validation, field detection and transformation"]
    Replay["Research replay or pilot CLI"] --> Engine
    Engine --> Preview["Analyst preview and release policy"]
    Preview --> Approval["Explicit approval"]
    Approval --> Export["Exact approved JSON bytes"]
    Engine --> Run["Research candidate and trial records"]
    Run --> Predict["Recipient predictions"]
    Predict --> Score["Independent scoring"]
    Answers["Expected answers"] --> Score
```

The service binds to the loopback address. C0 preserves the original for research comparison. C1 removes sensitive values, C2 maps them to broader categories, and C3 substitutes scoped tokens. The research runner retains structurally valid candidates for measurement, including cases the analyst policy withholds. The scorer joins predictions to expected answers. The [supported profile](PROFILE.md) defines the accepted STIX objects, synthetic identifiers and release rules.

## Reproduce the example and run the tests

Use a shell with the virtual environment active and `PYTHONPATH=src`. Replay creates a new destination file and refuses to overwrite it. Use a fresh directory for each run.

```sh
run_dir=$(mktemp -d)
python -m cti_workbench replay fixtures/inputs/d01.json "$run_dir/candidate.json"
cmp "$run_dir/candidate.json" examples/d01-redacted.json
python -m cti_workbench score "$run_dir/candidate.json" fixtures/scorer/d01-answer.json
make verify
```

The example score reports whether the recipient recovers the expected blocking domain. The verification target runs the Python unit tests, checks that the example and score reproduce, and type-checks and builds the web client. The [12 December 2026 verification run](https://github.com/afc96/cti-release-workbench/actions/runs/48969486260) passed 25 Python tests, reproduced the example and built the web client. These checks establish repeatability for the included examples. The held-out evaluation is still pending.

## Research status and roadmap

| Stage | Deliverable |
|---|---|
| Implemented | Four sanitisation conditions, validation, approval and export, paired replay and scoring. |
| Development pilot complete | Forty synthetic objects across four incident groups. Scoped tokens recovered the exact same-host links in 4 of 4 cases. During blocking-only tasks they also revealed 2 of 2 eligible additional true links. The small denominators limit these observations to the pilot. [Aggregate measurements](evidence/M3-pilot-summary.json) |
| Next | Agree the timing unit and evidence thresholds, then freeze an independent evaluation set and protocol. |
| Planned | Run and score the held-out cases. Review results by field and purpose before publishing any recommendations to the Evidence screen. |

The current profile covers a bounded set of fictional STIX inputs. The default Evidence screen displays **Benchmark results pending**.

## Contributing and licensing

Review the [security and data handling notes](SECURITY.md) before sharing an example. See the [contribution guide](CONTRIBUTING.md) for checks and synthetic fixture conventions. The [licensing notice](LICENSING.md) records the proposed licence and its approval status.

## Before committing

Stage the files you intend to commit and run `python3 tools/check_index.py` from the repository root. The check reads the Git index and flags local environment files, cookie jars, logs, uploads and common literal mail password settings. CI runs the same check on checkout. Review the staged diff separately for sensitive content in other formats and use a dedicated secret scanner for history.
