'use strict';

/*
 * Maintenance job: "fs-cleanup" (Filesystem cleanup).
 *
 * The admin panel forks this script (child_process.fork) and waits for the
 * IPC message { task, success } before reporting the job as successful in
 * the UI. The work here is simulated but realistic: clear leftover scratch
 * files from the /tmp working area.
 *
 * NOTE: when Object.prototype.execArgv is polluted with ["--eval=..."], this
 * script NEVER RUNS - node evaluates the --eval code at startup instead and
 * exits without sending the IPC message, so the runner reports the job as
 * failed. That is the exact behaviour the official lab shows.
 */

const fs = require('fs');

const SCRATCH_GLOBS = [
    '/tmp/render-*.partial.html',
    '/tmp/upload-*.tmp'
];
const LAST_RUN_MARKER = '/tmp/fs-cleanup-last-run.txt';

// Simulated scratch files "removed" from the filesystem.
const removed = SCRATCH_GLOBS.length;

fs.writeFileSync(LAST_RUN_MARKER, new Date().toISOString() + '\n');

console.log(`[fs-cleanup] removed ${removed} scratch file set(s), marker -> ${LAST_RUN_MARKER}`);

if (process.send) {
    process.send({ task: 'fs-cleanup', success: true, removed });
}
