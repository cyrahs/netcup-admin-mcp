# netcup SCP MCP bridge: server.py on the official mcp SDK, with its
# hash-locked dependencies (requirements.txt).
FROM ghcr.io/astral-sh/uv:0.13.6-python3.12-trixie-slim@sha256:bf889bda77474aa50c351caf1538b855ef2b7a30add45f26ca50dcb6ade06402

ENV UV_NO_CACHE=1 \
    UV_PYTHON_DOWNLOADS=0 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data

COPY requirements.txt /tmp/requirements.txt
RUN uv venv /opt/venv \
 && uv pip install --python /opt/venv/bin/python --require-hashes -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt \
 && /opt/venv/bin/python -c "import mcp.server.fastmcp, httpx, uvicorn"

COPY server.py /app/server.py

USER 10001:10001
# 8000: sign-in page and /healthz; 8001: MCP (Streamable HTTP at /mcp).
EXPOSE 8000 8001
CMD ["/opt/venv/bin/python", "/app/server.py"]
