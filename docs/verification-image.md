# Offline verification image

`verify/Containerfile` builds the image an automated verifier, such as an
[ai-sdlc](https://github.com/os-santiago/ai-sdlc) installation, runs this
repository's unit tests in. Verifiers of that kind run tests with no network,
a read-only root filesystem, a non-root user and CPU and memory bounds, so
every dependency must already be in the image.

The image holds:

- Python 3.13 (`python:3.13-slim`, pinned by digest);
- the runtime and dev dependencies of `pyproject.toml`, installed from
  `verify/requirements.txt` with `pip --require-hashes` (wheels only);
- `openssl`, `htpasswd` (apache2-utils) and `git`, which the offline tests of
  `deploy/gen-auth.sh` and `deploy/gen-tls.sh` call.

It contains no project source. The verifier mounts the checkout, and the test
command puts its `src/` on the path.

## Published image

Each push to `main` that changes `verify/`, `pyproject.toml` or the workflow
publishes `ghcr.io/os-santiago/context-peer-verify` (tags `main` and
`sha-<commit>`) with the workflow's `GITHUB_TOKEN`. The job summary of the
**Verification image** workflow shows the reference to pin, for example
`ghcr.io/os-santiago/context-peer-verify@sha256:...`. Always pin the digest,
never a tag. The published image is the one the workflow
tested, not a rebuild. Pull requests build the image and run the tests in it,
but publish nothing.

## Test command

Run it from the repository root with the image's `/bin/sh`:

```sh
set -eu
venv=$(mktemp -d "${TMPDIR:-/tmp}/cpeer-venv.XXXXXX")
/usr/local/bin/python3 -I -m venv --system-site-packages --without-pip "$venv"
site=$("$venv/bin/python" -I -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
printf 'import sys; sys.dont_write_bytecode = True\n%s\n' "$PWD/src" > "$site/context-peer-src.pth"
exec "$venv/bin/python" -I -B -m pytest -q -p no:cacheprovider -m "not integration"
```

As a verifier argument list it is `["/bin/sh", "-c", "<the lines above joined with '; '>"]`.

- Many tests start `sys.executable -m context_peer.cli` with a minimal
  environment, so `PYTHONPATH` cannot reach them. A throwaway virtual
  environment in `$TMPDIR` that sees the image's packages and the checkout's
  `src/` (through a `.pth` file) makes `context_peer` importable in every
  child interpreter, whatever the checkout's path. Each run makes its own.
- The same `.pth` file, `-B` and `-p no:cacheprovider` keep bytecode and the
  pytest cache out of the checkout, so it can be mounted read-only.
- `-I` keeps the working directory and `PYTHON*` variables out of the test
  runner's start-up.
- The tests write and execute scripts (copies of `deploy/*.sh`) under
  `$TMPDIR`, so it must be writable and allow execution. Docker mounts
  `--tmpfs` as `noexec` unless told `exec`.
- The image has a passwd entry for uid 1000 (`cpeer-verify`), the user the
  tests run as: some of them look their own user up. Docker and Kubernetes add
  no entry for a numeric user (podman does).

### What does not run offline

- Tests marked `integration` need a NATS JetStream server or a container
  engine; they are deselected. Other tests that need a server
  (`CPEER_TEST_NATS_URL`) skip themselves. The **CI** workflow's
  `integration` job runs all of them.
- A few tests need root (file ownership changes, `prepare-files.sh`) and skip
  as a non-root user, as they do in CI.
- Two tests check `.gitignore` coverage with `git` and skip when the checkout
  has no `.git` directory.

Measured on 2026-12-25 with podman (`--network none --read-only --user
1000:1000 --tmpfs /tmp`, no injected passwd entry, 1 GiB memory, 1 CPU,
checkout mounted read-only, no `.git`): 825 passed, 51 skipped, 1 expected
failure, 143 deselected, in 95 to 110 seconds, with a peak of about 200 MB.
Two consecutive runs gave the same result. With a `.git` checkout, as in the
workflow, the two git tests also run (827 passed).

Static analysis runs offline in the same image:
`ruff check --no-cache .` and `ruff format --check --no-cache .`.

## Reproduce locally

```sh
podman build -f verify/Containerfile -t localhost/context-peer-verify:dev verify
podman run --rm --network none --read-only --user 1000:1000 \
  --tmpfs /tmp:rw,exec,size=1g,mode=1777 --memory 1g \
  -v "$PWD:/workspaces/repository:ro,Z" -w /workspaces/repository \
  -e HOME=/tmp -e TMPDIR=/tmp \
  localhost/context-peer-verify:dev /bin/sh -c "$(sed -n '/^set -eu$/,/^exec /p' docs/verification-image.md | paste -sd ';')"
```

## Updating dependencies

`verify/requirements.in` lists the same requirements and ranges as
`pyproject.toml` (`dependencies` plus the `dev` extra);
`verify/check_requirements.py` (run by `tests/test_verify_image.py` and the
workflow) fails when they drift or
when a pin in `verify/requirements.txt` falls outside its declared range. After changing `pyproject.toml`, update
`verify/requirements.in` and regenerate the hash-pinned lock in the image's
base:

```sh
podman run --rm -v "$PWD/verify:/w:Z" -w /w \
  docker.io/library/python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 \
  sh -c 'pip install -q pip-tools && pip-compile -q --generate-hashes --allow-unsafe --strip-extras \
    --no-header --output-file requirements.txt requirements.in'
```

After the change merges, pin the new digest from the workflow summary in the
verifier's configuration.
