'use strict';

/*
 * Maintenance job: "db-cleanup" (Database cleanup).
 *
 * The admin panel forks this script (child_process.fork) and waits for the
 * IPC message { task, success } before reporting the job as successful in
 * the UI. The work here is simulated but realistic: prune the stale-session
 * table that the "database" accumulates.
 *
 * NOTE: when Object.prototype.execArgv is polluted with ["--eval=..."], this
 * script NEVER RUNS - node evaluates the --eval code at startup instead and
 * exits without sending the IPC message, so the runner reports the job as
 * failed. That is the exact behaviour the official lab shows.
 */

const fs = require('fs');

const STALE_TABLE = '/tmp/stale-sessions.json';

// Simulated stale rows "pruned" from the table.
const pruned = [
    'session-1f4a-expired',
    'session-9b2c-expired',
    'session-77e0-expired'
];

fs.writeFileSync(STALE_TABLE, JSON.stringify([]));

console.log(`[db-cleanup] pruned ${pruned.length} stale sessions -> ${STALE_TABLE}`);

if (process.send) {
    process.send({ task: 'db-cleanup', success: true, pruned: pruned.length });
}
