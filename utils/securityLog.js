// Security event log (OWASP "logging and monitoring"). Records what happened, who (user id
// when known), from where (IP, User-Agent) and when. It never stores emails, passwords or
// codes. Writing an event must never break the request it describes, so any database error
// is only printed to the server console.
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
