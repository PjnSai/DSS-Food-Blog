const IDLE_TIMEOUT = 1000 * 60 * 15; // 15 minutes

// Validates the section and redirects user when user-agent/ip is changed
// Includes Idle timeout
export function validateSession(req, res, next) {
    const now = Date.now();

    if (req.session.user) {
        // Retrieve session information and compare it with cuuret
        const userAgentChanged = req.session.ua !== req.get("User-Agent");
        // The IP check can be switched off (SESSION_BIND_IP=false) for users whose address
        // changes mid-session, such as mobile networks. The User-Agent check always applies.
        const bindToIp = process.env.SESSION_BIND_IP !== "false";
        const ipChanged = bindToIp && req.session.ip !== req.ip;
        const lastActivity = req.session.lastActivity || now;
        const idleTooLong = now - lastActivity > IDLE_TIMEOUT;

        if (userAgentChanged || ipChanged || idleTooLong) {
            // Destroys the session if 
            req.session.destroy(() => {
                let reason = '';
                if (userAgentChanged || ipChanged) reason = 'integrity=1';
                else if (idleTooLong) reason = 'timeout=1';

                return res.redirect(`/login?${reason}`);
            });
        } else {
            req.session.lastActivity = now; // Update last activity
            next();
        }
    } else {
        next();
    }
}
