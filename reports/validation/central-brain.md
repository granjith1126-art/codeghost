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

## Not covered

No run used the local model. Whole requests were compared on ten repositories, so a difference on another kind of repository is possible.
