FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/TimoStaudinger/hexos-mcp" \
      org.opencontainers.image.description="Unofficial MCP server for HexOS (not affiliated with HexOS)" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /install /usr/local
RUN useradd --system --uid 10001 --no-create-home hexos-mcp
USER 10001
ENV PYTHONUNBUFFERED=1 MCP_PORT=8765
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"MCP_PORT\",\"8765\")}/healthz', timeout=4)"
ENTRYPOINT ["hexos-mcp"]
