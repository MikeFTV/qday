const crypto = require('crypto');

// Session key agreement with the browser
const ecdh = crypto.createECDH('prime256v1');
const serverKey = ecdh.generateKeys();

// Long-lived signing pair for webhooks
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

module.exports = { serverKey, publicKey, privateKey };
