<?php
// Lab backend (runs inside Apache 2.4.52 as mod_php replacement via CGI is
// overkill; we use a tiny PHP-less approach: pure static + a CGI script).
// Instead we implement the app in a CGI python script — see cgi-bin.
session_start();
$_SESSION['visits'] = ($_SESSION['visits'] ?? 0) + 1;
?>
<!DOCTYPE html>
<html><head><title>Lab Home</title></head>
<body>
<h1>Home</h1>
<p>Welcome to the lab.</p>
<?php if (isset($_SESSION['user'])): ?>
<p>Logged in as <?= htmlspecialchars($_SESSION['user']) ?></p>
<p><a href="/admin">Admin panel</a></p>
<p><a href="/my-account">My account</a></p>
<?php else: ?>
<p><a href="/login">Login</a></p>
<?php endif; ?>
</body></html>
