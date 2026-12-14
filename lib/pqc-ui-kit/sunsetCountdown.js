/**
 * lib/pqc-ui-kit/sunsetCountdown.js — Headless legacy-sunset countdown (WP-J4).
 *
 * Pure-JS, framework-agnostic countdown to the legacy secp256k1 sunset T
 * (Gate G2). Given a sunset timestamp, computes days/hours/minutes/seconds
 * remaining and whether the sunset has expired.
 *
 * No DOM, no framework, no network.
 */
const MS_PER_DAY = 24 * 60 * 60 * 1000;
const MS_PER_HOUR = 60 * 60 * 1000;
const MS_PER_MINUTE = 60 * 1000;
const MS_PER_SECOND = 1000;

/**
 * Compute the countdown state relative to ``sunsetMs`` (epoch ms).
 *
 * @param {number} sunsetMs — legacy sunset timestamp (epoch ms)
 * @param {number} [nowMs=Date.now()] — current time (injectable for tests)
 * @returns {{ expired: boolean, days: number, hours: number, minutes: number,
 *   seconds: number, totalSeconds: number, progress: number }}
 */
export function sunsetCountdown(sunsetMs, nowMs = Date.now()) {
    if (typeof sunsetMs !== "number" || !Number.isFinite(sunsetMs)) {
        throw new Error("sunsetCountdown: sunsetMs must be a finite number");
    }

    const remainingMs = Math.max(0, sunsetMs - nowMs);
    const expired = remainingMs <= 0;

    const totalSeconds = Math.floor(remainingMs / MS_PER_SECOND);
    const days = Math.floor(remainingMs / MS_PER_DAY);
    const hours = Math.floor((remainingMs % MS_PER_DAY) / MS_PER_HOUR);
    const minutes = Math.floor((remainingMs % MS_PER_HOUR) / MS_PER_MINUTE);
    const seconds = Math.floor((remainingMs % MS_PER_MINUTE) / MS_PER_SECOND);

    // Progress = fraction of the countdown elapsed (0..1). Needs a start
    // time; without one, treat progress as 0 when not expired, 1 when expired.
    const progress = expired ? 1 : 0;

    return {
        expired,
        days,
        hours,
        minutes,
        seconds,
        totalSeconds,
        remainingMs,
        progress,
        sunsetMs,
    };
}

/**
 * Format the countdown as a human-readable string.
 *
 * @param {object} countdown — result of sunsetCountdown
 * @returns {string}
 */
export function formatCountdown(countdown) {
    if (countdown.expired) {
        return "Legacy sunset expired";
    }
    const parts = [];
    if (countdown.days > 0) parts.push(`${countdown.days}d`);
    if (countdown.hours > 0 || parts.length > 0)
        parts.push(`${countdown.hours}h`);
    if (countdown.minutes > 0 || parts.length > 0)
        parts.push(`${countdown.minutes}m`);
    parts.push(`${countdown.seconds}s`);
    return parts.join(" ");
}

export {MS_PER_DAY, MS_PER_HOUR, MS_PER_MINUTE, MS_PER_SECOND};
