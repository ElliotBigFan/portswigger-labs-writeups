<?php
require __DIR__ . '/common.php';

$user = current_username();
$all = users();
page_start('My account');
?>
<section class="gql-card">
    <h1>My account</h1>
    <?php nav(); ?>

    <?php if (!$user): ?>
        <div class="gql-notice gql-error">Please log in first.</div>
    <?php else: ?>
        <p>Logged in as <strong><?= e($user) ?></strong>.</p>
        <p>
            Current email:
            <strong><?= e((string) $all[$user]['email']) ?></strong>
        </p>

        <form id="email-form">
            <div class="gql-field">
                <label for="email">New email</label>
                <input
                    id="email"
                    type="email"
                    value="new1@gmail.com"
                    required
                >
            </div>
            <button class="gql-button" type="submit">Update email</button>
        </form>

        <div id="email-status" class="gql-notice" hidden></div>

        <script>
        document.getElementById('email-form').addEventListener('submit', async (event) => {
            event.preventDefault();

            const email = document.getElementById('email').value;
            const status = document.getElementById('email-status');

            const response = await fetch('/graphql/v1', {
                method: 'POST',
                headers: {
                    'Accept': 'application/json',
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    query: `
                        mutation changeEmail($input: ChangeEmailInput!) {
                            changeEmail(input: $input) {
                                email
                            }
                        }
                    `,
                    operationName: 'changeEmail',
                    variables: {
                        input: { email },
                    },
                }),
            });

            const result = await response.json();
            status.hidden = false;
            status.className = result.errors
                ? 'gql-notice gql-error'
                : 'gql-notice gql-success';
            status.textContent = result.errors
                ? result.errors[0].message
                : `Email updated to ${result.data.changeEmail.email}`;
        });
        </script>
    <?php endif; ?>
</section>
<?php page_end(); ?>
