// Token refresh for Foodly sign-in (FOOD-2)
const crypto = require("crypto");
const jwt = require("jsonwebtoken");

const ACCESS_TOKEN_TTL = "15m";
const REFRESH_TOKEN_MS = 7 * 24 * 60 * 60 * 1000;

const hash = (token) => crypto.createHash("sha256").update(token).digest("hex");

async function issueTokens(db, userId) {
  const refreshToken = crypto.randomBytes(32).toString("hex");
  await db.collection("refreshTokens").insertOne({
    userId,
    tokenHash: hash(refreshToken),
    expiresAt: new Date(Date.now() + REFRESH_TOKEN_MS),
    revokedAt: null,
  });
  const accessToken = jwt.sign({ sub: userId }, process.env.JWT_SECRET, {
    expiresIn: ACCESS_TOKEN_TTL,
  });
  return { accessToken, refreshToken };
}

async function rotateRefreshToken(db, refreshToken) {
  // Revoke the old token and read it in one step.
  const stored = await db.collection("refreshTokens").findOneAndUpdate(
    { tokenHash: hash(refreshToken), revokedAt: null, expiresAt: { $gt: new Date() } },
    { $set: { revokedAt: new Date() } }
  );
  if (!stored) {
    throw new Error("Invalid refresh token");
  }
  return issueTokens(db, stored.userId);
}

module.exports = { issueTokens, rotateRefreshToken };