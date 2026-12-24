# The central brain: same results before and after (2026-12-24)

Question: does sending every request through `codeghost_core/brain/` change what CodeGhost finds or fixes? It was not meant to,
and it does not make CodeGhost repair more bugs.

## Fixed set of repositories

`python -m evaluation.same_results`: eight public repositories at pinned commits (NodeGoat, dvpwa, govwa,
vulnerable-java-application, railsgoat, DVWA, flask, zlib) and two small projects the script writes. 43 runs per version: `scan`,
`fix`, `investigate` and the website's scan and heal, plus runs with the project's tests on one small project. Built-in rules
only, no model. Compared: findings, patches, reports, every `summary.json` field, exit codes and each file of the corrected repository.

| Comparison | Result |
|---|---|
| Before (976bb00) against itself | 43 of 43 runs identical |
| Before against after (c53bec3), `scan` and `fix` on the command line | identical in all 22 runs, apart from the added fields |
| Same, `investigate` | identical, except that `target` in `summary.json` names the real repository, not a deleted temporary folder |
| Same, website | identical in 9 of 11 runs; the other two changed as listed below |
| Command line against website, before | 9 of 11 patches equal |
| Command line against website, after | 11 of 11 patches equal |

What changed on the website:

1. It follows the repository's `.codeghost.yml` and known-findings list, as planned (seen on the project that has one).
2. The downloaded patch keeps Windows line endings. It used to lose them, so for a file with such line endings it differed from the
   command line's patch (seen on DVWA).

## Repair benchmark

The 40 development bugs of the repeat set, run with the central brain and compared with the runs before it: 38 are identical to the
first baseline. The other two (ansible/4, keras/37) already changed with the two defect fixes that came before this step; run again
on that version (976bb00), their patches equal the ones made now. Outcomes are the same for all 40. **None is repaired**, as before.
Rows: `repair_benchmark/central-brain-repeat.json`.

## Old command line

`main.py --mode heal` (with and without `--in-place`), `fix`, `scan`, `explain` and `pr` printed the same text before and after. For the
last four, a stand-in replaced the embedding model, which cannot be downloaded on the machine used; they were not compared with the real one.

## Stopping and permissions

`tests/test_brain.py` and `tests/test_brain_website.py`: a request stopped after each of its nine steps and resumed gives the same
patch, reports and corrected repository as one that was not stopped; each protected step is refused without its permission; files
inside a repository cannot add a step or a permission.

## Three checks before acceptance (2026-12-24)

### 1. Permissions

`tests/test_brain_permissions.py` opens every way in (each command, `tests --rerun`, the commit hook, each old mode, each website
action, resumed tasks) on a repository full of traps: files that ask for permissions, a planted task record, test and setup files that
leave a mark when they run, and git settings and hooks that start programs. New commands, modes and website actions fail the test
until somebody adds them. Found and fixed:

- **A folder's own git settings could start a program during a plain scan** (`core.fsmonitor`, `filter.*.clean`, hooks). This is older than the
  central brain. It needs a folder that arrives with its `.git`, such as an unpacked archive; a repository cloned from a link does not
  bring settings or hooks. Every git command now switches them off.
  The same comparison as at the top, repeated after these changes: 43 of 43 runs identical.
- The old modes `explain` and `pr` did not go through the brain, so `--mode pr --live` published without its check.
- A record found without its saved data could name a cache, model or baseline file on this machine. It is refused now.

### 2. Crashes

`tests/test_brain_recovery.py` copies the disk at every moment a crash could matter in a nine-step request (before and after each step, before and
after each record, in the middle of each write) and continues from each copy: same result every time. The suite runs a part of them;
`CODEGHOST_ALL_CRASHES=1` runs all. Processes are also really killed around writing into the folder and around publishing, against a
local git repository and a stand-in for GitHub's API: never more than one pull request. Found and fixed:

- A crash in the middle of writing a file into the person's folder left half a file, and resuming took it for the person's own edit.
- `resume` could start while the first run was still alive, so both worked on the same request.
- On the website, a fix run that failed three times could not be started again.
- A website scan record was not written in one move, so a crash could lose it.

If CodeGhost dies while publishing, it cannot know what GitHub received. It does not try again by itself; the person looks and gives the command
again, which finds the open pull request or opens the missing one.

### 3. A real local model

The same command was run on the version before the central brain (976bb00) and on this one, with a real model answering through llama.cpp
on the CPU: SmolLM2 1.7B Instruct, Q4_K_M, Apache-2.0. The Qwen2.5-Coder model CodeGhost ships with cannot be downloaded
on that machine; see below. SmolLM2 is a general model, so these runs say nothing about how good the fixes are.

| Run | Model calls, before / now | Prompts, options and answers | Patch |
|---|---|---|---|
| `fix`, a small project with 11 findings | 20 / 20 | identical | identical |
| Same, `--candidates 1` | 9 / 9 | identical | identical |
| Same, `investigate` | 20 / 20 | identical | identical |
| Same, website | 20 / 20 | identical | identical |
| NodeGoat, `fix` | 3 / 3 | identical | identical |
| NodeGoat, `investigate` | 3 / 3 | identical | identical |
| NodeGoat, website | 3 / 3 | identical | identical |
| dvpwa without its static files, `fix` | 6 / 6 | identical | no fix in either |

**The shipped model**, Qwen2.5-Coder 1.5B, runs on GitHub's machines. The job `action (1.5b)` in `cli-and-docker.yml` fixes a small project with it (2 of 2 findings, 0 of 2 with
rules only), and then asks it the same questions directly and through the central brain, on the command line and the website
(`test_a_real_model_answers_the_same_with_and_without_the_brain`).

Model name, candidates asked for and verified, confidence and the lists of open findings are identical too; only the added state fields
differ. Hashes of all 84 calls: `real_model/calls.json`. With a missing model file the note and the result are the same as before.

`tests/test_brain_model.py` keeps this in the suite with a stand-in for llama.cpp: choice of model by memory, `--model-path`, the three ways a model
can be unusable, 1, 3 and 5 candidates, and answers that are wrong, broken, missing or fail. Found and fixed:

- A damaged model file ended the whole request (older than the central brain). Now the rules run and the result says why there was no model.
- `investigate --model-path` was forgotten when a stopped investigation continued.
- In one process, a second request with another `--model-path` got the first model.

## Not covered

Whole requests were compared on ten repositories, so a difference on another kind of repository is possible.
