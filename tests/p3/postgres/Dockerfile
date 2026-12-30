FROM postgres:16-alpine@sha256:cf78e76683b9ca8c5733cbbdce6c9262b45b6767934dd0a95e671f9a0fc20685
RUN apk add --no-cache pgbouncer=1.25.2-r0 openssl python3 py3-pip \
    && python3 -m venv /opt/pg-lab \
    && /opt/pg-lab/bin/pip install --no-cache-dir 'psycopg[binary]==3.3.2' 'asyncpg==0.31.0' 'jsonschema==4.24.0'
