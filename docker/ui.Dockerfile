# syntax=docker/dockerfile:1
FROM nginx:1.27-alpine
COPY ui /usr/share/nginx/html
COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
