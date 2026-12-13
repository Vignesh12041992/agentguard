FROM node:22-slim AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY src ./src
RUN npm run build && npm prune --omit=dev --ignore-scripts

FROM node:22-slim
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json agentguard.yaml ./
COPY bin ./bin
RUN mkdir -p /data/certs /data/state /data/public && chown -R node:node /data
ENV AGENTGUARD_CERT_DIR=/data/certs \
    AGENTGUARD_STATE_DIR=/data/state \
    AGENTGUARD_PUBLIC_DIR=/data/public \
    AGENTGUARD_HOST=0.0.0.0
USER node
EXPOSE 8899
ENTRYPOINT ["node", "bin/agentguard-proxy.mjs"]
CMD ["start"]
