FROM node:24-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json tsconfig.server.json vite.config.ts ./
COPY src ./src
COPY tests ./tests

RUN npm run build && npm test

EXPOSE 8080

CMD ["npm", "start"]
