FROM node:20-alpine
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install --omit=dev
COPY index.js ./
RUN mkdir -p /app/data
EXPOSE 3003
CMD ["npm", "start"]
