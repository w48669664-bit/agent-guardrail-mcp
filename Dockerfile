ARG BASE_IMAGE=apify/actor-python:3.12
FROM ${BASE_IMAGE}

WORKDIR /usr/src/app
RUN rm -rf /usr/src/app/* /usr/src/app/.actor /usr/src/app/.dockerignore /usr/src/app/.gitignore

# Install runtime Apify SDK (>=3.0.0, compatible with pydantic 2.14+) and pytest for offline self-verification
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt "pytest>=8.0.0"

# Copy Actor source, schemas, and tests
COPY . ./

# Fail fast at build time if any module has syntax errors
RUN python3 -m compileall -q src tests

# Default entrypoint supports Apify Standby MCP Server mode and standard batch Actor runs
CMD ["python3", "-m", "src"]
