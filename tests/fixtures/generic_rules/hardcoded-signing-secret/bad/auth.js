const jwt = require("jsonwebtoken");
function sign(payload) {
  return jwt.sign(payload, "hardcoded-jwt-signing-key-xyz");
}
module.exports = { sign };
