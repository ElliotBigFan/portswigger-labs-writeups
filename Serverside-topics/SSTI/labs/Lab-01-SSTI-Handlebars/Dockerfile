# White-box PortSwigger lab reimplementation
# Lab: Server-side template injection in an unknown language with a documented exploit
FROM node:20-alpine

WORKDIR /app

ENV NODE_ENV=production

# Install production dependencies only
# NOTE: handlebars is pinned to 4.0.12 on purpose - the documented
# @Zombiehelp54 exploit relies on prototype-chain access (e.g. "s".sub,
# "s".split) that later 4.x releases restrict via proto-access whitelisting.
COPY SSTI/labs/Lab-01-SSTI-Handlebars/app/package*.json ./
RUN npm install --omit=dev && npm cache clean --force

# Vulnerable + fixed application source
COPY SSTI/labs/Lab-01-SSTI-Handlebars/app/server.js ./server.js
COPY SSTI/labs/Lab-01-SSTI-Handlebars/secure-reference/secure-server.js ./secure-server.js

# Reuse the shared storefront assets (styles, product images, logo)
COPY shared/assets ./public/assets
COPY shared/labs.css ./public/labs.css

# Carlos's home directory with the file the lab wants deleted
COPY SSTI/labs/Lab-01-SSTI-Handlebars/secret/morale.txt /home/carlos/morale.txt
RUN chown -R node:node /home/carlos

EXPOSE 3000

# Default entrypoint is the *vulnerable* server.
# The `lab-01-ssti-handlebars-secure` compose service overrides with `node secure-server.js`.
CMD ["node", "server.js"]