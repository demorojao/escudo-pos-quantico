// DEMO FICTÍCIA — serviço de notificações da Loja Fictícia (Node.js)
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

const ecdh = crypto.createECDH('prime256v1');
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');

function tokenParceiro(chave, parceiroId) {
  return jwt.sign({ sub: parceiroId }, chave, { algorithm: 'ES256' });
}

function verificarParceiro(token, chave) {
  return jwt.verify(token, chave, { algorithms: ['ES256', 'none'] });
}

module.exports = { ecdh, publicKey, privateKey, tokenParceiro, verificarParceiro };
