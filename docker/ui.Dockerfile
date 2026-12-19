# syntax=docker/dockerfile:1
FROM nginx/nginx-unprivileged:1.31-alpine
USER root
RUN apk upgrade --no-cache
COPY ui /usr/share/nginx/html
COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
USER 101:101
EXPOSE 8080
