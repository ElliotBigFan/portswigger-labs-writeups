# White-box PortSwigger lab reimplementation
# Lab: Exfiltrating sensitive data via server-side prototype pollution
#
# Pin node:14-alpine + Express 4.17.1 EXACTLY (no ^): on newer Node/Express
# builds every gadget in this lab (json spaces detection, execSync shell/input)
# is patched and the lab is NOT solvable.
FROM node:14-alpine

WORKDIR /app

ENV NODE_ENV=production

# Tools the lab itself needs:
#  - vim       : the polluted `shell` gadget — execSync runs the maintenance
#               "command" inside vim, whose `:!` ex command executes shell
#               commands typed on stdin
#  - curl      : used by the exfiltration payload to reach the OOB collector
#  - coreutils : base64 used to wrap exfiltrated data
RUN apk add --no-cache vim curl coreutils

# Install production dependencies only (Express 4.17.1, pinned)
COPY package*.json ./
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force

# Application source (server.js = vulnerable, secure-server.js = fixed,
# collector.js = local Burp-Collaborator stand-in, jobs/ = maintenance tasks)
COPY . .

# Carlos' home directory + the lab secret. The server reads this file at
# submit time to check the answer, so the exfiltration has to return exactly
# what is inside it.
RUN mkdir -p /home/carlos && printf 's3cr3t-v4lu3-9d8f4c2b1a7e6d5f' > /home/carlos/secret

EXPOSE 3000

# Default entrypoint is the *vulnerable* server.
# The `lab-secure` compose service overrides this with `node secure-server.js`;
# the `collector` service runs `node collector.js`.
CMD ["node", "server.js"]
