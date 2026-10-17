# White-box PortSwigger lab reimplementation
# Lab: Bypassing flawed input filters for server-side prototype pollution
#
# Node 14 + Express 4.17.1 are pinned deliberately: on newer Node/Express the
# prototype-pollution gadgets of this lab are patched and DO NOT work.
FROM node:14-alpine

WORKDIR /app

ENV NODE_ENV=production

# Install production dependencies only (Express, pinned EXACTLY in package.json)
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force

# Application source (server.js = vulnerable, secure-server.js = fixed)
COPY . .

EXPOSE 3000

# Default entrypoint is the *vulnerable* server.
# The `lab-secure` compose service overrides this with `node secure-server.js`.
CMD ["node", "server.js"]
