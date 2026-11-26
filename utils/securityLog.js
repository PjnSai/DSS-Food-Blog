// Security event log. Stores the event type, user id (if known), IP, User-Agent and time, never
// emails, passwords or codes. A logging error is only printed, so it cannot break the request.
export async function logSecurityEvent(db, eventType, req, userId = null) {
  try {
    await db.query(
      "INSERT INTO security_events (user_id, event_type, ip_address, user_agent) VALUES ($1, $2, $3, $4)",
      [userId, eventType, req.ip, (req.get("User-Agent") || "").slice(0, 300)]
    );
  } catch (err) {
    console.error("Could not write security event:", err.message);
  }
}
