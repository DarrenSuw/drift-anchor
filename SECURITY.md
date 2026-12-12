# Security policy

drift-anchor is a research and portfolio project. It is not a supported product, and the deployed stack is normally switched off (`pipeline_enabled = false`).

## Reporting a vulnerability

Please report security issues privately through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for a security problem.

Useful details to include:

- the affected file, module or Terraform resource
- steps to reproduce, or a proof of concept
- the impact you expect

You should get a first reply within 7 days.

## Scope

In scope: the code and infrastructure definitions in this repository (`src/`, `infra/`, `scripts/`, `.github/workflows/`).

Out of scope: the public datasets the project evaluates on (UNSW-NB15, CSE-CIC-IDS2018, CTU-13), and the static showcase page in `docs/`, which makes no network calls beyond loading its own files.
