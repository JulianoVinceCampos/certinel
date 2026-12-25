FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS construtor
WORKDIR /projeto
# A lista de permissões em .dockerignore limita os metadados e o código do pacote.
COPY pyproject.toml README* LICENSE* ./
COPY src/certinel/ ./src/certinel/
RUN python -m pip install --no-cache-dir .

COPY tools/build_web.py ./tools/build_web.py
COPY web/index.html web/style.css web/app.js ./web/
RUN python tools/build_web.py --out _site

FROM nginx:stable-alpine-slim@sha256:2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682
RUN rm -r /usr/share/nginx/html && mkdir /usr/share/nginx/html && rm -f /etc/nginx/conf.d/default.conf
COPY --chmod=0444 deploy/nginx.conf /etc/nginx/nginx.conf
COPY --from=construtor --chmod=0444 /projeto/_site/index.html /projeto/_site/style.css /projeto/_site/app.js /projeto/_site/catalogo.json /usr/share/nginx/html/

USER 101:101
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/index.html"]
# Inicia o Nginx diretamente, sem scripts que reescrevam a configuração.
ENTRYPOINT ["nginx"]
CMD ["-g", "daemon off;"]
