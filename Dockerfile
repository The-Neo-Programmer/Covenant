FROM node:22-alpine
WORKDIR /app
COPY package.json server.js vercel.json ./
COPY src ./src
COPY api ./api
COPY public ./public
COPY data ./data
EXPOSE 3031
CMD ["node", "server.js"]
