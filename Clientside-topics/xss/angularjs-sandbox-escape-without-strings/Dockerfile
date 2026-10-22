# White-box PortSwigger lab reimplementation
# Lab: Reflected XSS with AngularJS sandbox escape without strings
FROM node:20-alpine

WORKDIR /app

ENV NODE_ENV=production

# Install production dependencies only (Express)
COPY package*.json ./
RUN npm install --omit=dev && npm cache clean --force

# Application source (server.js = vulnerable, secure-server.js = fixed)
COPY . .

EXPOSE 3000

# Default entrypoint is the *vulnerable* server.
# The `lab-secure` compose service overrides this with `node secure-server.js`.
CMD ["node", "server.js"]
