<?php
require __DIR__ . '/common.php';

$mail = array_values(array_filter(
    read_json(MAILBOX_FILE),
    static fn (array $item): bool => str_contains(
        (string) ($item['to'] ?? ''),
        'local-exploit'
    )
));

page_start('Email client');
?>
<section class="panel">
    <h1>Email client</h1>
    <p class="muted">
        Local training-only mailbox. The real Academy lab uses an exploit server
        email client. Only messages delivered to the simulated exploit mailbox
        are visible here.
    </p>

    <?php header_links(); ?>

    <?php if (!$mail): ?>
        <div class="notice">
            No exploit-mailbox messages yet. Use the parser-discrepancy payload
            during registration.
        </div>
    <?php else: ?>
        <?php foreach (array_reverse($mail) as $item): ?>
            <div class="notice">
                <strong>To:</strong> <?= e((string) $item['to']) ?><br>
                <strong>Subject:</strong> Confirm your account<br>
                <a href="/confirm.php?token=<?= e((string) $item['token']) ?>">
                    Activate <?= e((string) $item['username']) ?>
                </a>
            </div>
        <?php endforeach; ?>
    <?php endif; ?>
</section>
<?php page_end(); ?>
