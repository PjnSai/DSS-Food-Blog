// Friendly error page for browsers. It shares no variables with the normal pages, so it is safe
// to use before the session exists (rate limiters, CSRF errors). If rendering fails, it falls
// back to a plain-text answer so an error never turns into a second error.
export function sendErrorPage(res, status, title, message, action = {}) {
  const { href = "/", text = "Back to home" } = action;
  res.status(status);
  if (typeof res.render !== "function") return res.send(message);
  res.render("error.ejs", { title, message, actionHref: href, actionText: text }, (err, html) => {
    if (err) return res.type("text/plain").send(message);
    return res.send(html);
  });
}
