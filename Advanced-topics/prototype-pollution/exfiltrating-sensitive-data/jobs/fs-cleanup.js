'use strict';

/*
 * Simulated maintenance job (mirrors the real lab).
 * The admin panel runs this as a SYSTEM COMMAND:
 *     child_process.execSync('node /app/jobs/fs-cleanup.js', { cwd: '/home/carlos' })
 * A clean run exits 0 => the jobs runner reports success:true.
 */
console.log('[fs-cleanup] purging orphaned uploads ... 0 files removed');
