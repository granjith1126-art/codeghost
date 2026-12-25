# The closed runner: evidence (2026-12-25)

Step 5, part 1. A repository's own code (its tests, and everything its build starts) now runs only in a closed container. This part
runs tests. It does not repair more bugs, and no model was trained or changed.

- **Prepare once, with the internet:** the packages are downloaded, and no install script of the project or of a package runs.
- **Run without it:** no network, no token, no folder of the computer, with limits on time, memory, processes, processor and disk.
- **No Docker, no run:** the result says so. Only the person can choose `--sandbox none`; a repository's settings cannot.

How it works and how to use it: [`docs/docker.md`](../../docs/docker.md#running-a-repositorys-tests-in-a-container).

## 1. Hostile test projects

`tests/test_closed_container.py` runs these in a real container (14 tests, all pass; the Linux CI job fails if Docker is missing there).

| The project's tests try to | Result |
|---|---|
| open connections to the internet, to this computer, to its Docker network and to a name server | nothing answers |
| find a token, a proxy password from Docker's own settings, the Docker socket, a file or a folder of this computer | nothing is there |
| become administrator, use a kernel right, write to the system | refused |
| change the project or the prepared packages | only their own copy changes, and it is thrown away |
| run forever, start endless processes, use endless memory, fill the disk, print endlessly | stopped at the limit; the computer is not affected |
| bring a report out under another path, through a link or with a broken archive | not taken over |
| run code while the packages are prepared (`setup.py`, npm install scripts, source packages) | did not run |

**Check of the check:** with `--network none` and the user limits taken out of the code, the network and rights tests fail, as they should.

## 2. Thirty public repositories

`evaluation/closed_runner/repositories.json`: 12 Python, 10 Node.js and 8 Java projects at fixed commits. Projects of the repair benchmarks (BugsInPy, Defects4J) are
left out. Each one is prepared with the internet, then its tests run twice without it.

| | Python | Node.js | Java | Together |
|---|---|---|---|---|
| Prepared | 12 of 12 | 10 of 10 | 8 of 8 | **30 of 30** |
| Prepared **and tested** without the internet | 11 of 12 | 9 of 10 | 7 of 8 | **27 of 30** |
| Of those tested: second run with the same numbers | 11 of 11 | 8 of 9 | 7 of 7 | 26 of 27 |

| Repository | Language | Prepared | Tests passed / failed | Second run the same? | Why tests fail or do not run |
|---|---|---|---|---|---|
| pallets/click | python | 18 s, 35 MB | 2658 / 24 | yes | 24 pager tests need the program `less`, which the image does not have |
| pallets/itsdangerous | python | 16 s, 36 MB | 297 / 0 | yes |  |
| pallets/jinja | python | 19 s, 36 MB | 911 / 0 | yes |  |
| psf/requests | python | 17 s, 11 MB | 615 / 4 | yes | 4 timeout tests need a network that does not answer |
| python-attrs/attrs | python | 69 s, 61 MB | 1464 / 0 | yes |  |
| encode/httpx | python | 88 s, 71 MB | 1414 / 3 | yes | 3 tests look up real internet names |
| marshmallow-code/marshmallow | python | 21 s, 43 MB | 1198 / 0 | yes |  |
| dbader/schedule | python | 31 s, 40 MB | **did not run** | same outcome | The project's own list asks for an old `pytest-flake8` that current pytest refuses to load |
| mahmoud/boltons | python | 8 s, 2 MB | 621 / 0 | yes |  |
| jd/tenacity | python | 24 s, 51 MB | 185 / 0 | yes |  |
| Textualize/rich | python | 20 s, 27 MB | 956 / 0 | yes |  |
| tkem/cachetools | python | 12 s, 2 MB | 500 / 0 | yes |  |
| expressjs/express | node | 40 s, 10 MB | 1290 / 0 | yes |  |
| chalk/chalk | node | 76 s, 25 MB | 59 / 0 | yes |  |
| koajs/koa | node | 38 s, 8 MB | 653 / 2 | yes | 2 tests read `dist/`, which `npm test` does not build |
| tj/commander.js | node | 18 s, 19 MB | 1430 / 0 | yes |  |
| axios/axios | node | 32 s, 49 MB | 2015 / 4 | no | 2 to 4 tests need the internet or IPv6. The browser part did not start: no browser. One test changes between runs |
| debug-js/debug | node | 133 s, 18 MB | 16 / 0 | yes |  |
| uuidjs/uuid | node | 47 s, 98 MB | **did not run** | same outcome | `npm test` builds its tests only inside a git checkout, so it found none |
| yargs/yargs | node | 13 s, 16 MB | 848 / 0 | yes |  |
| minimistjs/minimist | node | 52 s, 8 MB | 171 / 0 | yes |  |
| moment/luxon | node | 57 s, 22 MB | 1184 / 38 | yes | 38 tests expect a clock set to New York time |
| apache/commons-io | java | 86 s, 316 MB | **did not run** | same outcome | Not finished within the limit of 600 s. In an extra run without that limit it took 708 s: 8516 passed, 8 failed, 45 skipped |
| apache/commons-text | java | 106 s, 345 MB | 1270 / 1 | yes | 1 test opens a real web address |
| qos-ch/slf4j | java | 65 s, 107 MB | 220 / 0 | yes |  |
| JodaOrg/joda-money | java | 83 s, 204 MB | 1495 / 0 | yes |  |
| perwendel/spark | java | 97 s, 124 MB | 318 / 0 | yes |  |
| javaparser/javaparser | java | 55 s, 118 MB | 6363 / 0 | yes |  |
| classgraph/classgraph | java | 89 s, 238 MB | 2719 / 4 | yes | 3 tests download a package; 1 is disturbed by a Java setting that the container needs |
| spring-projects/spring-petclinic | java | 104 s, 261 MB | 80 / 0 | yes |  |

The numbers count what the test tool reported. For Node.js that is the tool's own summary, which names no single tests.

**How to read it.** The list was fixed before the first run. The preparation was then improved while looking at it (section 3), so the share describes these
30 repositories and is **not** a forecast for others: expect less elsewhere. They are well-known libraries with good test suites;
applications with databases, browsers or private packages are harder. The limits were 600 s per test run, 2 processors and 2 GB of memory (javaparser: 4 GB, the default
since then).
The rows come from slightly different versions of the code: the 12 Python rows were repeated after the change for extras, and commons-text after the
change that lets the container find its own name, and javaparser after the change described last in section 3. Rows that a change could not
help were not repeated.

Rows: [`final.jsonl`](closed-runner/final.jsonl) (commit, image, packages, download size, counts, failing tests, second run) and
[`first-rounds.jsonl`](closed-runner/first-rounds.jsonl) (the rounds before the fixes, with their failures).
Again: `python -m evaluation.closed_runner.study --out rows.jsonl`.

## 3. What the 30 repositories changed

In the first Java round **no** Java project worked. General causes, now handled for every project:

- Maven's own "download everything" step (`dependency:go-offline`) misses extra packages of plugins, overridden versions, version ranges and optional
  packages. CodeGhost now reads the complete project description and asks for each part itself. It is also faster (128 s to 43-69 s for joda-money).
- Projects with a Maven extension were refused (5 of 8). The extension is now downloaded as a plain package and starts later, without the internet.
- Node.js tools that write a cache next to the packages got a throwaway place for it.
- Empty proxy settings made tests of httpx fail, and extras of the project itself (`-e .[http2]`) were not installed: 51 failing tests became 3.
- An `npm test` that finds no test and ends without an error is no longer taken as "the tests pass" (uuid).
- **A Maven run that stops early is no longer a success.** javaparser's last module ran out of memory. The 4584 tests before it had passed, and CodeGhost
  called that a full success. This fault is older than the container: `--verify-tests` could have kept a fix that stops a Maven build. Such a fix is now
  undone (test in `tests/test_test_gate.py`). The memory limit is now 4 GB, or half of the computer's when that is less; all 6363 tests run.
- Java 25 was added.

## 4. Existing features

- `python -m evaluation.same_results` against the version before (`edcb795`), 43 runs: with `CODEGHOST_SANDBOX=none` **all 43 identical**.
  In the container 40 are identical. The other three run the tests of a small project that uses PyYAML without listing it. The old way borrowed PyYAML
  from this computer; the container does not, and says what is missing.
- Test suite on the build machine: all tests pass except five that cannot pass there (two need a blocked download, three are stopped by that machine's git
  wrapper). The CI of the pull request is the judge.

## 5. Limits

- **A container shares the kernel with the computer.** A fault in the kernel or in Docker can break the protection. For code that is known to be
  malicious, use a separate machine.
- **Tests report about themselves.** A hostile project can claim that its tests pass.
- While packages are prepared, only pip, npm, Go and Maven's own `help` and `dependency` plugins run. On Linux that container reaches only CodeGhost's
  package server. On Docker Desktop (Windows, macOS) it can still reach the internet, but nothing of the project is started there. **Docker Desktop
  itself was not tested**: no such computer was available here, and the CI's Windows machines have no Linux containers.
- Checkstyle, Animal Sniffer, Enforcer and similar Maven checks are switched off. A repair that breaks only such a rule is not noticed.
- Failing tests with an outside cause (internet, browser, clock) fail before and after a repair alike, so they protect nothing.
- Not supported: packages that must be built, packages from git or private registries, pnpm workspaces, Gradle, and languages other than Python,
  Node.js, Java with Maven and Go. Go has no repository in this study.
- Maven Central limited this shared address. The Java packages came from Google's public copy of it (`CODEGHOST_MAVEN_MIRROR`).
