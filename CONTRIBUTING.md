# Contributing

For a bug report, include the command or screen, expected behaviour, actual behaviour and the smallest fictional bundle that reproduces the issue. Use invented identifiers and the domains and address ranges in the [supported profile](PROFILE.md). Keep private incident data, keys and unpublished research material out of issues, commits and pull requests.

For a change, start from a fresh branch, install the dependencies in the [README](README.md), activate the virtual environment and run `make verify`. Add a focused regression test when changing a transformation, reference handling, scoring denominator or release decision. For UI changes, also rehearse the README flow through download. Describe the visible effect and the checks run in the pull request.

Changes to the evaluation protocol should state the affected task, denominator and comparison. Keep development fixtures labelled as development data. Check the [licensing status](LICENSING.md) before offering code for redistribution.
