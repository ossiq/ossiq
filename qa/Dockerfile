# syntax=docker/dockerfile:1
# Regression-matrix image: Node 22, pnpm, Python 3.12, uv, and ossiq from this checkout.
# The image is the sandbox: smoke_matrix.py starts one throwaway container per step, so npm
# installs, `uv sync` and sdist builds never run on the host.
# Build: just qa-build  (docker build -f qa/Dockerfile -t ossiq-qa .)
FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends curl git ca-certificates gnupg \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.9.26 /uv /uvx /usr/local/bin/

# pnpm 10 writes lockfileVersion 9.0, the only one OSS IQ reads. Pinned, so a run is repeatable.
# npm 11.20 knows `min-release-age` and its `-exclude`; the npm 10 that ships with Node 22 knows neither.
RUN npm install -g npm@11.20.0 pnpm@10.34.8

# pip 26 is the first with `uploaded-prior-to`; the image's pip is older. Scenario setup steps install
# this wheel into the project's venv, so they need no index for it.
RUN pip download --no-deps -d /opt/wheels pip==26.2.2

# The registries and data-API mocks scenario cases run against (qa/services/serve.py). Its own venv,
# so pypiserver never lands next to a project under test.
RUN uv venv /opt/qa-services && uv pip install --python /opt/qa-services/bin/python pypiserver
COPY qa/services /opt/qa-services-app

# ossiq from uv.lock into its own venv. Only the binary is linked into /opt/ossiq-bin, which goes
# on PATH: the venv's python must never shadow the python of the project under test.
COPY pyproject.toml uv.lock README.md LICENSE hatch_build.py /opt/ossiq-src/
COPY src /opt/ossiq-src/src
RUN cd /opt/ossiq-src \
    && UV_PROJECT_ENVIRONMENT=/opt/ossiq uv sync --frozen --no-dev --no-editable \
    && mkdir /opt/ossiq-bin && ln -s /opt/ossiq/bin/ossiq /opt/ossiq-bin/ossiq
ENV PATH="/opt/ossiq-bin:${PATH}"

# The scripted agent of qa/skill_policy.py and the committed skills it checks itself against. After the ossiq
# layers, so editing either never reinstalls ossiq.
COPY qa/skill_policy.py /opt/qa-policy/skill_policy.py
COPY skills /opt/qa-policy/skills
RUN ln -s /opt/qa-policy/skill_policy.py /opt/ossiq-bin/ossiq-policy

RUN useradd -m -u 1000 qarunner \
    && mkdir -p /work /cache && chown qarunner:qarunner /work /cache
USER qarunner
WORKDIR /work
