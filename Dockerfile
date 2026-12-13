FROM node:22-bookworm-slim
WORKDIR /opt/guardian
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts && mkdir /data && chown node:node /data
COPY src/entry/hosted.mjs ./src/entry/hosted.mjs
COPY src/integrations/delivery.mjs ./src/integrations/delivery.mjs
COPY src/analysis/checks.mjs src/analysis/flow.mjs src/analysis/scope-flow.mjs src/analysis/dependencies.mjs ./src/analysis/
COPY src/ui/dashboard.html ./src/ui/dashboard.html
USER node
ENV HOST=0.0.0.0 PORT=8080 GUARDIAN_STATE=/data
VOLUME ["/data"]
EXPOSE 8080
CMD ["node","src/entry/hosted.mjs"]
