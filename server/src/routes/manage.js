const crypto = require("node:crypto");
const express = require("express");
const pool = require("../config/db");

const router = express.Router();

function asyncHandler(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

function parseId(value) {
  if (!/^[1-9]\d*$/.test(value)) return null;
  const id = Number(value);
  return Number.isSafeInteger(id) ? id : null;
}

async function findManagedItem(id, token) {
  if (typeof token !== "string" || token.length !== 43) return null;
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  const [items] = await pool.execute(
    `SELECT id, type, title, description, category, location, event_date, status, storage_location, photo_url,
            contact_name, contact_email, public_name, public_contact, moderation_status, moderation_reason, created_at
     FROM items WHERE id = ? AND management_token_hash = ?`,
    [id, tokenHash],
  );
  return items[0] || null;
}

function invalid(message) {
  const error = new Error(message);
  error.status = 400;
  return error;
}

function requiredText(value, field, maxLength) {
  if (typeof value !== "string" || !value.trim() || value.trim().length > maxLength) {
    throw invalid(`${field} is required and must be at most ${maxLength} characters.`);
  }
  return value.trim();
}

function validDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(date.valueOf()) && date.toISOString().slice(0, 10) === value;
}

router.patch("/:id/edit", asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) throw invalid("Item ID is invalid.");
  const item = await findManagedItem(id, req.get("x-management-token"));
  if (!item) return res.status(404).json({ error: "Managed item not found." });
  if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) throw invalid("Request body must be a JSON object.");
  const title = requiredText(req.body.title, "Title", 120);
  const description = requiredText(req.body.description, "Description", 2000);
  const category = requiredText(req.body.category, "Category", 60);
  const location = requiredText(req.body.location, "Location", 160);
  if (!validDate(req.body.eventDate)) throw invalid("Enter a valid item date.");
  const publicName = typeof req.body.publicName === "string" ? req.body.publicName.trim().slice(0, 100) : "";
  const publicContact = typeof req.body.publicContact === "string" ? req.body.publicContact.trim().slice(0, 254) : "";
  await pool.execute(
    `INSERT INTO listing_revisions
      (item_id, title, description, category, location, event_date, public_name, public_contact, photo_url)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [id, title, description, category, location, req.body.eventDate, publicName, publicContact, item.photo_url],
  );
  res.status(202).json({ item: { id, status: "pending_review", moderation_status: "published" }, revisionStatus: "pending_review" });
}));

router.patch("/:id/resolve", asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) throw invalid("Item ID is invalid.");
  const item = await findManagedItem(id, req.get("x-management-token"));
  if (!item) return res.status(404).json({ error: "Managed item not found." });
  await pool.execute(
    "UPDATE items SET status = 'resolved', status_before_resolved = status WHERE id = ?",
    [id],
  );
  res.json({ item: { id, status: "resolved" } });
}));

router.patch("/:id/remove", asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) throw invalid("Item ID is invalid.");
  const item = await findManagedItem(id, req.get("x-management-token"));
  if (!item) return res.status(404).json({ error: "Managed item not found." });
  await pool.execute("UPDATE items SET moderation_status = 'removed' WHERE id = ?", [id]);
  res.json({ item: { id, moderation_status: "removed" } });
}));

router.get("/:id", asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) throw invalid("Item ID is invalid.");
  const item = await findManagedItem(id, req.get("x-management-token"));
  if (!item) return res.status(404).json({ error: "Managed item not found." });

  const [claims] = await pool.execute(
    `SELECT id, claimant_name, claimant_email, message, status, created_at
     FROM claims WHERE item_id = ? ORDER BY created_at DESC`,
    [id],
  );
  res.json({ item, claims });
}));

router.patch("/:id/status", (_req, res) => {
  res.status(403).json({ error: "Only staff can change item status." });
});

router.patch("/:id/claims/:claimId", (_req, res) => {
  res.status(403).json({ error: "Only staff can decide claims." });
});

module.exports = router;
