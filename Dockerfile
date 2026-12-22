FROM node:18-alpine
WORKDIR /app
COPY package.json server.js ./
COPY data ./data
COPY public ./public
COPY scripts ./scripts
RUN mkdir -p uploads && chown -R node:node /app
USER node
EXPOSE 3000
CMD ["node", "server.js"]
