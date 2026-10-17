'use strict';

/*
 * Simulated maintenance job (mirrors the real lab).
 * The admin panel runs this as a SYSTEM COMMAND:
 *     child_process.execSync('node /app/jobs/db-cleanup.js', { cwd: '/home/carlos' })
 * A clean run exits 0 => the jobs runner reports success:true.
 * (When Object.prototype is polluted with `shell`/`input`, this script is
 *  never even started — vim takes the place of /bin/sh — which is exactly the
 *  gadget the lab exploits.)
 */
console.log('[db-cleanup] vacuuming the posts table ... 0 stale rows removed');
