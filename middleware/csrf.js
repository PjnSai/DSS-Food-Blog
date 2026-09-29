import csrf from "csurf";

// Cookie-based CSRF tokens are not needed because the application already
// uses server-side sessions. The token is stored in the session by csurf.
export const csrfProtection = csrf({ cookie: false });
