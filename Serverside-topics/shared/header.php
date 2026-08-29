<?php $pageTitle = $pageTitle ?? 'We Like To Shop'; ?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= htmlspecialchars($pageTitle, ENT_QUOTES, 'UTF-8') ?></title>
    <link rel="stylesheet" href="/shared/labs.css?v=20260828-product-image">
</head>
<body>
<header class="site-header"><div class="header-inner">
    <a href="/"><img class="shop-logo" src="/shared/assets/shop.svg" alt="We Like To Shop"></a>
    <a class="home-link" href="/">Home</a>
</div></header>
<main class="page-shell">
