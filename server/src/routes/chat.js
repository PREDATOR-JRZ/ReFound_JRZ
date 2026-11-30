const crypto = require("node:crypto");
const express = require("express");
const pool = require("../config/db");
const { requireStaff } = require("./staffAuth");

const router = express.Router();
const guestCookieName = "refound_guest";
const messageLimits = new Map();

function asyncHandler(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

function invalid(message) {
  const error = new Error(message);
  error.status = 400;
  return error;
}

function parseId(value) {
  if (!/^[1-9]\d*$/.test(value)) return null;
  const id = Number(value);
  return Number.isSafeInteger(id) ? id : null;
}

function cookieValue(req, name) {
  const match = (req.headers.cookie || "").split(";").map((part) => part.trim()).find((part) => part.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.slice(name.length + 1)) : null;
}

function hash(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function guestIdentity(req, res) {
  let token = cookieValue(req, guestCookieName);
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
    token = crypto.randomBytes(32).toString("base64url");
  }
  res.cookie(guestCookieName, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 365 * 24 * 60 * 60 * 1000,
    path: "/",
  });
  return { kind: "guest", token, keyHash: hash(token) };
}

function rateLimited(req, res) {
  const ip = req.ip;
  const now = Date.now();
  const entry = messageLimits.get(ip);
  if (!entry || now - entry.startedAt >= 60 * 1000) {
    messageLimits.set(ip, { startedAt: now, count: 1 });
    return false;
  }
  if (entry.count >= 30) {
    res.status(429).json({ error: "Too many chat actions. Try again in a minute." });
    return true;
  }
  entry.count += 1;
  return false;
}

async function ensureGuestSession(token) {
  await pool.execute(
    "INSERT INTO guest_sessions (token_hash) VALUES (?) ON DUPLICATE KEY UPDATE last_seen_at = CURRENT_TIMESTAMP",
    [hash(token)],
  );
}

async function findItemForChat(itemId) {
  const [items] = await pool.execute(
    "SELECT id, management_token_hash, title FROM items WHERE id = ? AND moderation_status = 'published'",
    [itemId],
  );
  return items[0] || null;
}

router.post("/conversations", asyncHandler(async (req, res) => {
  if (rateLimited(req, res)) return;
  const itemId = parseId(req.body?.itemId);
  if (!itemId) throw invalid("Listing ID is invalid.");
  const item = await findItemForChat(itemId);
  if (!item) return res.status(404).json({ error: "Published listing not found." });
  const guest = guestIdentity(req, res);
  await ensureGuestSession(guest.token);

  const ownerKey = `management:${item.management_token_hash}`;
  const interestedKey = `guest:${guest.keyHash}`;
  const [existing] = await pool.execute(
    "SELECT id, status FROM chat_conversations WHERE item_id = ? AND owner_key = ? AND interested_key = ?",
    [itemId, ownerKey, interestedKey],
  );
  let conversation = existing[0];
  if (!conversation) {
    const [result] = await pool.execute(
      "INSERT INTO chat_conversations (item_id, owner_key, interested_key) VALUES (?, ?, ?)",
      [itemId, ownerKey, interestedKey],
    );
    conversation = { id: result.insertId, status: "open" };
  }
  res.status(201).json({ conversationId: conversation.id, itemTitle: item.title, status: conversation.status });
}));

router.get("/conversations", asyncHandler(async (req, res) => {
  const guest = guestIdentity(req, res);
  await ensureGuestSession(guest.token);
  const interestedKey = `guest:${guest.keyHash}`;
  const [rows] = await pool.execute(
    `SELECT c.id, c.item_id, c.status, c.updated_at, i.title
     FROM chat_conversations c JOIN items i ON i.id = c.item_id
     WHERE c.interested_key = ? OR c.owner_key = ?
     ORDER BY c.updated_at DESC LIMIT 100`,
    [interestedKey, interestedKey],
  );
  res.json({ conversations: rows });
}));

async function authorizeConversation(req, res, conversationId) {
  const guest = guestIdentity(req, res);
  await ensureGuestSession(guest.token);
  const guestKey = `guest:${guest.keyHash}`;
  const managementToken = req.get("x-management-token");
  const ownerKey = typeof managementToken === "string" && /^[A-Za-z0-9_-]{43}$/.test(managementToken)
    ? `management:${hash(managementToken)}`
    : null;
  const [rows] = await pool.execute(
    `SELECT c.*, i.management_token_hash
     FROM chat_conversations c JOIN items i ON i.id = c.item_id
     WHERE c.id = ? AND (c.interested_key = ? OR c.owner_key = ? OR c.owner_key = ?)`,
    [conversationId, guestKey, guestKey, ownerKey || ""],
  );
  if (!rows.length) return { guest, forbidden: true };
  return { guest, conversation: rows[0], forbidden: false };
}

router.get("/conversations/:id/messages", asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) throw invalid("Conversation ID is invalid.");
  const access = await authorizeConversation(req, res, id);
  if (access.forbidden) return res.status(404).json({ error: "Conversation not found." });
  const [messages] = await pool.execute(
    "SELECT id, sender_kind, sender_key_hash, message, created_at FROM chat_messages WHERE conversation_id = ? ORDER BY created_at ASC LIMIT 500",
    [id],
  );
  res.json({ messages });
}));

router.post("/conversations/:id/messages", asyncHandler(async (req, res) => {
  if (rateLimited(req, res)) return;
  const id = parseId(req.params.id);
  if (!id) throw invalid("Conversation ID is invalid.");
  const access = await authorizeConversation(req, res, id);
  if (access.forbidden) return res.status(404).json({ error: "Conversation not found." });
  if (access.conversation.status === "blocked") return res.status(403).json({ error: "This chat has been blocked." });
  const message = typeof req.body?.message === "string" ? req.body.message.trim() : "";
  if (!message || message.length > 2000) throw invalid("Message is required and must be at most 2000 characters.");
  const managementToken = req.get("x-management-token");
  const managementKey = typeof managementToken === "string" && /^[A-Za-z0-9_-]{43}$/.test(managementToken)
    ? `management:${hash(managementToken)}`
    : null;
  const senderKind = managementKey === access.conversation.owner_key ? "management" : "guest";
  const senderKeyHash = senderKind === "management" ? hash(managementToken) : access.guest.keyHash;
  await pool.execute(
    "INSERT INTO chat_messages (conversation_id, sender_kind, sender_key_hash, message) VALUES (?, ?, ?, ?)",
    [id, senderKind, senderKeyHash, message],
  );
  await pool.execute("UPDATE chat_conversations SET updated_at = CURRENT_TIMESTAMP WHERE id = ?", [id]);
  res.status(201).json({ ok: true });
}));

router.post("/conversations/:id/report", asyncHandler(async (req, res) => {
  if (rateLimited(req, res)) return;
  const id = parseId(req.params.id);
  if (!id) throw invalid("Conversation ID is invalid.");
  const access = await authorizeConversation(req, res, id);
  if (access.forbidden) return res.status(404).json({ error: "Conversation not found." });
  const reason = typeof req.body?.reason === "string" ? req.body.reason.trim() : "";
  if (!reason || reason.length > 1000) throw invalid("A report reason is required and must be at most 1000 characters.");
  await pool.execute(
    "INSERT INTO chat_reports (conversation_id, reporter_kind, reporter_key_hash, reason) VALUES (?, 'guest', ?, ?)",
    [id, access.guest.keyHash, reason],
  );
  await pool.execute("UPDATE chat_conversations SET status = 'reported' WHERE id = ?", [id]);
  res.status(201).json({ ok: true });
}));

router.post("/conversations/:id/block", asyncHandler(async (req, res) => {
  if (rateLimited(req, res)) return;
  const id = parseId(req.params.id);
  if (!id) throw invalid("Conversation ID is invalid.");
  const access = await authorizeConversation(req, res, id);
  if (access.forbidden) return res.status(404).json({ error: "Conversation not found." });
  await pool.execute("UPDATE chat_conversations SET status = 'blocked' WHERE id = ?", [id]);
  res.json({ ok: true });
}));

router.get("/moderation/reports", requireStaff, asyncHandler(async (req, res) => {
  const [reports] = await pool.execute(
    `SELECT r.*, c.item_id, i.title
     FROM chat_reports r JOIN chat_conversations c ON c.id = r.conversation_id
     JOIN items i ON i.id = c.item_id
     WHERE r.status = 'open' ORDER BY r.created_at DESC LIMIT 200`,
  );
  res.json({ reports });
}));

router.get("/moderation/conversations/:id", requireStaff, asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) throw invalid("Conversation ID is invalid.");
  const [reports] = await pool.execute("SELECT id FROM chat_reports WHERE conversation_id = ? AND status = 'open'", [id]);
  if (!reports.length) return res.status(403).json({ error: "Moderator access requires an open chat report." });
  const [messages] = await pool.execute(
    "SELECT id, sender_kind, message, created_at FROM chat_messages WHERE conversation_id = ? ORDER BY created_at ASC LIMIT 500",
    [id],
  );
  await pool.execute(
    "INSERT INTO moderation_actions (actor_staff_id, actor_username, target_type, target_id, action) VALUES (?, ?, 'chat', ?, 'view_reported_conversation')",
    [req.staffSession.session.userId, req.staffSession.session.username, String(id)],
  );
  res.json({ messages });
}));

module.exports = router;
