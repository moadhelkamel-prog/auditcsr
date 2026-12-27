FROM python:3.12-slim

WORKDIR /app
COPY auditcsr/ auditcsr/
COPY rules.json ./rules.json
COPY examples/ examples/
RUN useradd --create-home auditcsr && mkdir -p /data && chown auditcsr:auditcsr /data
USER auditcsr
VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=3s \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/healthz')" || exit 1
ENTRYPOINT ["python3", "-m", "auditcsr", "--db", "/data/auditcsr.db"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8765"]
