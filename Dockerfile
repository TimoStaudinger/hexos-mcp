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
# Run as 568:568, the "apps" user and group that TrueNAS (and so HexOS) uses for
# apps by default. Host-path mounts such as the secrets folder then only need to be
# readable by the apps user, as for any other TrueNAS app. Override with `user:`.
RUN groupadd --system --gid 568 apps \
 && useradd --system --uid 568 --gid 568 --no-create-home --shell /usr/sbin/nologin apps
USER 568:568
ENV PYTHONUNBUFFERED=1 MCP_PORT=8765
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"MCP_PORT\",\"8765\")}/healthz', timeout=4)"
ENTRYPOINT ["hexos-mcp"]
