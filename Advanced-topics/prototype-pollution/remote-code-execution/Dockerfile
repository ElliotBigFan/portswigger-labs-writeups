# White-box PortSwigger lab reimplementation
# Lab: Remote code execution via server-side prototype pollution
#
# Version pins are LOAD-BEARING (verified empirically):
#   - node:14-alpine (node 14.21.3): child_process.fork() still resolves
#     options.execArgv through the prototype chain. Node 20 is patched.
#   - express 4.17.1 EXACTLY (no ^): res.json() still resolves the
#     "json spaces" setting through Object.prototype. Express 4.21+ is patched.
FROM node:14-alpine

WORKDIR /app

ENV NODE_ENV=production

# curl is required INSIDE the lab container: the execArgv payload proves RCE
# by curling the out-of-band collector.
RUN apk add --no-cache curl

# Install production dependencies only (Express 4.17.1, pinned exactly)
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force

# Application source (server.js = vulnerable, secure-server.js = fixed,
# collector.js = Burp Collaborator stand-in, jobs/ = maintenance scripts)
COPY . .

# Carlos's morale file - the RCE goal is to delete it. It must exist at
# startup so the home page shows the "Lab not solved yet" banner.
RUN mkdir -p /home/carlos && echo "Carlos's morale was here" > /home/carlos/morale.txt

EXPOSE 3000

# Default entrypoint is the *vulnerable* server.
# The `lab-secure` and `collector` compose services override this command.
CMD ["node", "server.js"]
