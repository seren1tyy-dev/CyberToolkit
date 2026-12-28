# CyberTrace design notes

## Purpose

CyberTrace is a local folder-change review feature created for CyberToolkit. It compares a baseline inventory with a later inventory and organizes differences into an explainable timeline. It is a learning and triage aid, not a claim of novel scientific detection or a substitute for endpoint monitoring.

## Workflow

1. Choose a folder that you are authorized to inspect.
2. Capture a baseline while the folder is in a state you trust:
   `cybertoolkit trace-init ./folder --output ./baseline.json`
3. Keep the baseline outside the monitored folder and protect it from modification.
4. Run a later review:
   `cybertoolkit trace-review ./folder ./baseline.json --output ./review.json`
5. Review each event and its reason. Verify changes against your own deployment history and backups.

## What is compared

The baseline stores relative file paths, SHA-256 digests, byte sizes, and modification timestamps. The review identifies:
- Added files.
- Removed files.
- Files whose SHA-256 digest changed.
- Possible secret-pattern matches, with file and line but never the matched value.

Symbolic links and common generated directories are skipped by the shared file iterator. The baseline records the resolved root directory; reviewing a different root is rejected.

## Explainable prioritization

CyberTrace assigns points to file changes, with additional context for script/executable-like extensions and paths/names commonly associated with secrets or credentials. A large number of changes adds a small burst modifier. Possible secret-pattern matches add a capped contribution. The result is capped at 100 and grouped into none, low, medium, or high.

The score is deliberately simple and inspectable. It is not calibrated against a labeled dataset, is not a probability, and should not be interpreted as a confidence level. A software update, source-control checkout, or administrator action can create a high score. A malicious change can also evade the heuristics.

## Safety and privacy

- No network connection is made.
- No file is executed, extracted, modified, or deleted.
- Only file metadata and SHA-256 content fingerprints are stored in the baseline.
- Secret scanning uses local text-pattern heuristics; matched values are not copied into the report.
- Baselines should be kept separate and access-controlled. If an attacker can alter both the folder and baseline, integrity comparison can be defeated.
- The tool does not preserve a continuous event log; it compares two points in time. Changes made and reverted between snapshots may not be visible.

## Known limitations

- A timestamp is filesystem metadata and may be changed or preserved by copy tools.
- Hashing large folders can take time and disk I/O.
- Some files may be unreadable; errors are listed rather than silently treated as clean.
- File extension and path labels are contextual hints, not proof of maliciousness.
- The secret-pattern scanner can miss unknown formats and generate false positives.
- The current baseline is not cryptographically signed.

## Suggested next steps

A future release could support signed baselines, configurable exclusions, baseline version history, and a desktop timeline. These should preserve the current local-first and explainability principles.
