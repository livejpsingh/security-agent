FROM node:24-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src

RUN addgroup -S sentinel && adduser -S sentinel -G sentinel \
    && mkdir -p /workspace/.sentinel-trace \
    && chown -R sentinel:sentinel /app /workspace

USER sentinel
WORKDIR /workspace

ENV PORT=8787
ENV HOST=0.0.0.0
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8787/api/health || exit 1

CMD ["node", "/app/src/cli.ts", "serve", "--host", "0.0.0.0", "--port", "8787"]
