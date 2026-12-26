# Docker

## Command line image

```bash
docker run --rm -v "$PWD:/repo" ghcr.io/granjith1126-art/codeghost:latest scan /repo --strict
```

Rules only by default. The image is built and pushed by `.github/workflows/release.yml` when a `v*` tag is pushed; until a
tag exists, build it yourself from the repository.

## Website image

```bash
docker build -t codeghost .                                                     # scan + rule fixes
docker build -t codeghost --build-arg WITH_JAVA=1 --build-arg WITH_MODEL=1 .   # + Java compile check + local model
docker run -p 8000:8000 -v codeghost-data:/data codeghost
```

The image binds `0.0.0.0`, so the public-bind safeguards apply (no test execution, GitHub URLs only, rate limit 30 per hour,
24-hour retention). See [../DEPLOYMENT.md](../DEPLOYMENT.md).

## Running a repository's tests in a container

Every option that runs a repository's own code (`--verify-tests`, `--run-tests`, `tests --rerun`, `prepare --run-tests`, `replay`, the website's
heal) does so in a **closed container**. This is the default. Without Docker the tests are **not run**, and
the result says so.

1. **Prepare, once, with the internet.** CodeGhost reads which packages the project needs from its files, without running them, and
   downloads them into a Docker volume. No install script of the project or of a package runs: Python packages come ready-made (wheels)
   only, npm runs with `--ignore-scripts`, and for Maven only its own `help` and `dependency` plugins start. The preparing container can
   reach only a small server on your computer, which passes requests on to PyPI, npm, Maven Central or the Go proxy and records the
   SHA-256 of each download.
2. **Run, without the internet.** The tests get a copy of the source and the prepared packages (read-only). They have no network, no
   token or variable of yours, no folder of yours, an ordinary user without rights, and limits: 4 GB memory (or half of the computer's, when that is less), 2 processors, 512 processes,
   1 GB disk and the time limit of the command.

```bash
python codeghost.py prepare <repo>                # once; needs the internet
python codeghost.py prepare <repo> --run-tests    # prepare if needed, then run the tests
python codeghost.py fix <repo> --verify-tests     # works offline from now on
python codeghost.py prepare --list                # what is prepared; --remove deletes it
```

`--offline` or `CODEGHOST_OFFLINE=1` never uses the internet: a project that is not prepared is reported as such. For Maven, style, licence
and release checks (Checkstyle, Animal Sniffer, RAT, Enforcer and similar) are switched off: they are not tests, and several want the internet.

**Not supported**, and reported with the reason: packages that must be built on your computer (no wheel), packages from git or a private
registry, pnpm workspaces, and any language except Python, Node.js, Java with Maven, and Go. Projects whose tests need the internet, a database or a
browser fail or skip those tests.

**Limits of the protection.** A container shares the kernel with your computer, so a fault in the kernel or in Docker can break it.
The tests report about themselves, so a hostile project can claim that its tests pass. `--sandbox none` (or `CODEGHOST_SANDBOX=none`) is the
old way: the tests run as your user, with your files and network. Use it only for code you trust. What was tested:
[`reports/validation/closed-runner.md`](../reports/validation/closed-runner.md).
