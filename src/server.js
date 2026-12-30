'use strict';
const { createApp } = require('./app');
const { loadSecret } = require('./security');

const port = Number(process.env.PORT || 3000);
const { server } = createApp({
  secret: loadSecret(),
  dbPath: process.env.DB_PATH || 'webhooks.sqlite',
});
server.listen(port, () => console.log(`Webhook idempotente em http://127.0.0.1:${port}`));
