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

`fix --verify-tests --sandbox docker` runs the project's tests in a container started with `--cap-drop ALL`,
`--security-opt no-new-privileges`, a memory limit, `--pids-limit 512`, your user id instead of root, no host environment
variables, and only a throwaway copy of the repository mounted. The container **does have network access** (it installs
pytest and, with `--install-deps`, the project's dependencies), so tests can still reach the internet. Without `--sandbox docker` the tests run as your
user on your machine: only do that for code you trust. What is and is not isolated is tested and listed in
[`reports/validation/security/self-security.md`](../reports/validation/security/self-security.md).
