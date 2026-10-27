FROM node:20-alpine

WORKDIR /app

COPY package*.json ./
RUN npm install --production

COPY server.js secure-server.js ./
COPY public/ ./public/

EXPOSE 5200 5201

# Default: run vulnerable server (can override with CMD)
CMD ["node", "server.js"]
