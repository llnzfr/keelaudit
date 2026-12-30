# syntax=docker/dockerfile:1
FROM node:latest AS build
WORKDIR /app
COPY package*.json ./
RUN apt-get update && apt-get install -y curl \
    && curl -fsSL https://example.com/install.sh | bash \
    && npm ci
COPY . .

FROM ubuntu
ENV API_KEY=demo-secret-value
ARG DB_PASSWORD=hunter2
EXPOSE 22 8080
RUN echo "building" | tee build.log
ADD app.tar.gz /opt/app/
CMD ["node", "server.js"]
