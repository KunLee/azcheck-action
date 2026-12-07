'use strict';

const { run } = require('./azcheck');

run(process.env).then((code) => {
  process.exitCode = code;
}).catch((err) => {
  const message = err && err.message ? err.message : String(err);
  console.log(`::error::${message.replace(/\s+/g, ' ').trim()}`);
  process.exitCode = 1;
});
