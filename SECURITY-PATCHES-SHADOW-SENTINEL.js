/**
 * 🔒 SECURITY PATCH FILE
 * Fixes for Critical Vulnerabilities Identified in Audit
 * Auditor: Shadow-Sentinel
 */

// ============================================
// PATCH 1: Secure JWT Secret Configuration
// File: api-server-enhanced.js
// ============================================

// ❌ BEFORE (Vulnerable):
const JWT_SECRET = process.env.JWT_SECRET || 'latanda-web3-secret-key-2024';

// ✅ AFTER (Secure):
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
    logger.error('🔴 FATAL: JWT_SECRET environment variable is not set');
    logger.error('Application cannot start without a secure JWT secret');
    process.exit(1);
}

// Validate minimum secret length
if (JWT_SECRET.length < 32) {
    logger.error('🔴 FATAL: JWT_SECRET must be at least 32 characters');
    process.exit(1);
}

// ============================================
// PATCH 2: Remove Hardcoded Demo Account
// File: auth.js
// ============================================

// ❌ BEFORE (Vulnerable):
if (email === 'demo@latanda.online' && password === 'demo123') {
    await this.loginDemoUser(email, rememberMe);
}

// ✅ AFTER (Secure):
// Demo account removed. Use environment-based configuration if needed:
const DEMO_MODE = process.env.ENABLE_DEMO === 'true';
const DEMO_ACCOUNT = DEMO_MODE ? {
    email: process.env.DEMO_EMAIL,
    passwordHash: process.env.DEMO_PASSWORD_HASH // bcrypt hash, never plaintext
} : null;

// ============================================
// PATCH 3: Database Role Verification Middleware
// File: middleware/roleGuard.js (NEW FUNCTION)
// ============================================

/**
 * Verify user's role is current in database
 * Prevents using stale JWTs after role changes
 */
async function verifyRoleFreshness(req, res, next) {
    try {
        if (!req.user || !req.user.userId) {
            return res.status(401).json({
                success: false,
                error: { message: 'Authentication required', code: 401 }
            });
        }

        const dbUser = await db.query(
            'SELECT role, status, password_changed_at FROM users WHERE id = $1',
            [req.user.userId]
        );

        if (dbUser.rows.length === 0) {
            return res.status(401).json({
                success: false,
                error: { message: 'User not found', code: 401 }
            });
        }

        const user = dbUser.rows[0];

        // Check if user is active
        if (user.status === 'suspended' || user.status === 'banned') {
            return res.status(403).json({
                success: false,
                error: { message: 'Account suspended', code: 403 }
            });
        }

        // Check if role has changed
        if (user.role !== req.user.role) {
            logger.warn('Role mismatch detected', {
                userId: req.user.userId,
                jwtRole: req.user.role,
                dbRole: user.role
            });
            return res.status(403).json({
                success: false,
                error: {
                    message: 'Role mismatch. Please re-authenticate.',
                    code: 403
                }
            });
        }

        // Check if password was changed after token was issued
        const tokenIssuedAt = new Date(req.user.iat * 1000);
        if (user.password_changed_at && tokenIssuedAt < user.password_changed_at) {
            return res.status(403).json({
                success: false,
                error: {
                    message: 'Password changed. Please log in again.',
                    code: 403
                }
            });
        }

        next();
    } catch (error) {
        logger.error('Role verification error', { error: error.message });
        return res.status(500).json({
            success: false,
            error: { message: 'Verification failed', code: 500 }
        });
    }
}

// ============================================
// PATCH 4: Admin Rate Limiting
// File: api-server-enhanced.js
// ============================================

const adminLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 30, // limit each IP to 30 admin actions per windowMs
    message: {
        success: false,
        error: {
            message: 'Too many admin actions, please try again later.',
            code: 429,
            retryAfter: '15 minutes'
        }
    },
    // Skip for non-admin users (they have their own limits)
    skip: (req) => !req.user || req.user.role !== 'administrator'
});

// Apply to admin routes
app.use('/api/admin/', authenticateToken, verifyRoleFreshness, adminLimiter);
app.use('/api/payment/gateways', authenticateToken, verifyRoleFreshness, adminLimiter);
app.use('/api/security/', authenticateToken, verifyRoleFreshness, adminLimiter);

// ============================================
// PATCH 5: Audit Logging System
// File: audit-logger.js (NEW FILE)
// ============================================

class AuditLogger {
    constructor(db) {
        this.db = db;
    }

    async log(eventType, details) {
        const logEntry = {
            timestamp: new Date().toISOString(),
            event_type: eventType,
            user_id: details.userId || null,
            actor_role: details.actorRole || null,
            target_user_id: details.targetUserId || null,
            old_value: details.oldValue || null,
            new_value: details.newValue || null,
            ip_address: details.ip || null,
            user_agent: details.userAgent || null,
            success: details.success || false,
            details: JSON.stringify(details.metadata || {})
        };

        try {
            await this.db.query(`
                INSERT INTO audit_logs (
                    timestamp, event_type, user_id, actor_role, target_user_id,
                    old_value, new_value, ip_address, user_agent, success, details
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            `, Object.values(logEntry));
        } catch (error) {
            console.error('Failed to write audit log:', error);
        }
    }

    // Pre-defined event types
    async roleAssigned(actor, target, oldRole, newRole, req) {
        return this.log('ROLE_ASSIGNED', {
            userId: actor.id,
            actorRole: actor.role,
            targetUserId: target.id,
            oldValue: oldRole,
            newValue: newRole,
            ip: req.ip,
            userAgent: req.get('User-Agent'),
            success: true
        });
    }

    async adminLogin(user, success, req, reason = null) {
        return this.log('ADMIN_LOGIN', {
            userId: user.id,
            actorRole: user.role,
            ip: req.ip,
            userAgent: req.get('User-Agent'),
            success,
            metadata: { reason }
        });
    }

    async permissionDenied(user, attemptedAction, req) {
        return this.log('PERMISSION_DENIED', {
            userId: user?.id,
            actorRole: user?.role,
            ip: req.ip,
            userAgent: req.get('User-Agent'),
            success: false,
            metadata: { attemptedAction }
        });
    }
}

module.exports = AuditLogger;

// ============================================
// PATCH 6: Account Lockout Mechanism
// File: auth-middleware.js
// ============================================

const failedAttempts = new Map(); // In production, use Redis

const ACCOUNT_LOCKOUT = {
    maxAttempts: 5,
    lockoutDuration: 15 * 60 * 1000, // 15 minutes
    progressiveDelay: true
};

async function checkAccountLockout(email) {
    const key = `lockout:${email}`;
    const attempts = failedAttempts.get(key);

    if (!attempts) return { locked: false };

    if (attempts.count >= ACCOUNT_LOCKOUT.maxAttempts) {
        const lockoutEnds = attempts.lastAttempt + ACCOUNT_LOCKOUT.lockoutDuration;
        if (Date.now() < lockoutEnds) {
            const remaining = Math.ceil((lockoutEnds - Date.now()) / 1000 / 60);
            return {
                locked: true,
                message: `Account locked. Try again in ${remaining} minutes.`,
                remainingMinutes: remaining
            };
        } else {
            // Reset after lockout period
            failedAttempts.delete(key);
        }
    }

    return { locked: false };
}

async function recordFailedAttempt(email) {
    const key = `lockout:${email}`;
    const existing = failedAttempts.get(key) || { count: 0 };

    existing.count++;
    existing.lastAttempt = Date.now();
    failedAttempts.set(key, existing);

    return existing.count;
}

async function clearFailedAttempts(email) {
    failedAttempts.delete(`lockout:${email}`);
}

// ============================================
// DATABASE SCHEMA UPDATES
// ============================================

/*
-- Add audit_logs table
CREATE TABLE audit_logs (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    event_type VARCHAR(50) NOT NULL,
    user_id UUID REFERENCES users(id),
    actor_role VARCHAR(50),
    target_user_id UUID REFERENCES users(id),
    old_value TEXT,
    new_value TEXT,
    ip_address INET,
    user_agent TEXT,
    success BOOLEAN DEFAULT false,
    details JSONB,
    INDEX idx_audit_timestamp (timestamp),
    INDEX idx_audit_user (user_id),
    INDEX idx_audit_event (event_type)
);

-- Add columns to users table
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMP WITH TIME ZONE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMP WITH TIME ZONE;

-- Create index for role verification performance
CREATE INDEX idx_users_role_status ON users(id, role, status);
*/

// ============================================
// USAGE EXAMPLES
// ============================================

// Example: Protect role assignment endpoint
app.post('/api/admin/assign-role',
    authenticateToken,
    verifyRoleFreshness,
    adminLimiter,
    requireRole('super_admin'),
    async (req, res) => {
        const { userId, newRole } = req.body;
        const audit = new AuditLogger(db);

        // Get old role
        const oldUser = await db.query('SELECT role FROM users WHERE id = $1', [userId]);
        const oldRole = oldUser.rows[0]?.role;

        // Perform role change
        await db.query('UPDATE users SET role = $1 WHERE id = $2', [newRole, userId]);

        // Log the change
        await audit.roleAssigned(req.user, { id: userId }, oldRole, newRole, req);

        res.json({ success: true, message: 'Role updated' });
    }
);
