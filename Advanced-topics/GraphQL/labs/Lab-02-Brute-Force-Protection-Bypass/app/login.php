<?php
require __DIR__ . '/common.php';

page_start('My account');
?>
<section class="gql-card">
    <h1>My account</h1>
    <?php nav(); ?>
    <p>
        Try the supplied account first, then inspect the GraphQL request in
        Burp.
    </p>

    <form id="login-form">
        <div class="gql-field">
            <label for="username">Username</label>
            <input id="username" value="carlos" required>
        </div>
        <div class="gql-field">
            <label for="password">Password</label>
            <input id="password" type="password" required>
        </div>
        <button class="gql-button">Log in</button>
    </form>

    <div id="result"></div>
</section>

<script>
document.getElementById('login-form').addEventListener('submit', async (event) => {
    event.preventDefault();

    const body = {
        query: 'mutation login($input: LoginInput!) { login(input: $input) { token success } }',
        operationName: 'login',
        variables: {
            input: {
                username: document.getElementById('username').value,
                password: document.getElementById('password').value,
            },
        },
    };

    const response = await fetch('/graphql/v1', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
    });
    const result = await response.json();
    const output = JSON.stringify(result, null, 2);
    const authenticated = result.data?.login?.success;

    document.getElementById('result').innerHTML =
        '<pre class="gql-code">'
        + output
        + '</pre>'
        + (authenticated
            ? '<p class="gql-notice gql-success">Authenticated. Return to the home page.</p>'
            : '');
});
</script>
<?php page_end(); ?>
