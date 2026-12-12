# Disposable public CI fixture, not a production image lock.
FROM node:22.14.0-bookworm-slim AS node
FROM python:3.12.10-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-15 redis-server redis-tools libstdc++6 && rm -rf /var/lib/apt/lists/* \
    && useradd -u 65532 -U -M -s /usr/sbin/nologin aet \
    && for bin in initdb postgres psql; do ln -s /usr/lib/postgresql/15/bin/$bin /usr/local/bin/$bin; done
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && python -m pip install --no-cache-dir pip==25.1.1 \
    && mkdir -p /opt/aet/wheels
COPY fixture_dep-1.0.0-py3-none-any.whl /opt/aet/wheels/

# Explicit fixture tool versions; production images require independently pinned dependencies.
RUN npm install --prefix /opt/aet/tools --ignore-scripts --no-audit --no-fund pnpm@9.15.9 yarn@1.22.22 @yarnpkg/cli-dist@4.6.0 \
    && ln -s /opt/aet/tools/node_modules /opt/aet/managers \
    && python -m pip install --no-cache-dir uv==0.7.22 poetry==2.1.3
COPY manager_fixture.py /opt/aet/manager_fixture.py
