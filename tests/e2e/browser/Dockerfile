FROM mcr.microsoft.com/playwright:v1.56.0-noble
WORKDIR /work
RUN npm init -y >/dev/null && npm i --no-audit --no-fund playwright@1.56.0
COPY run.mjs /work/run.mjs
