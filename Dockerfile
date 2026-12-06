FROM node:22.23.4-alpine@sha256:0e1754758c2df4cfa3e68d59e2e1b7374bb7fd9ea6328eaaacf15cc934af8202 AS base
RUN npm install --global --ignore-scripts --no-audit npm@11.21.3
WORKDIR /app
COPY package.json package-lock.json .npmrc ./

FROM base AS development
RUN npm ci --ignore-scripts
COPY --chown=node:node tsconfig.json ./
COPY --chown=node:node src ./src
USER node
CMD ["node", "--import", "tsx", "--watch", "src/index.ts"]

FROM development AS build
USER root
RUN mkdir dist && chown node:node dist
USER node
RUN npm run build

FROM base AS production
ENV NODE_ENV=production
RUN npm ci --omit=dev --ignore-scripts
COPY --from=build /app/dist ./dist
USER node
EXPOSE 8080
CMD ["node", "dist/index.js"]
