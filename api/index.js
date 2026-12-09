'use strict';

const { createApp } = require('../src/app');

const app = createApp();

module.exports = async function vercelHandler(req, res) {
  return app.handler(req, res);
};
