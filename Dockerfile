FROM node:22-slim
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev && npm install tsx
COPY src/ ./src/
EXPOSE 8080
CMD ["npx", "tsx", "src/server.ts"]
