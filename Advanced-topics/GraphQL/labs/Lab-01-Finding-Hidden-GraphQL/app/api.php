<?php
require __DIR__ . '/common.php';

$query = (string) ($_GET['query'] ?? $_POST['query'] ?? '');
$variables = json_decode(
    (string) ($_GET['variables'] ?? $_POST['variables'] ?? '{}'),
    true
) ?: [];

if ($query === '') {
    gql_json(errors: [['message' => 'Query not present']]);
}

if (str_contains($query, '__schema{')) {
    gql_json(errors: [['message' => 'Introspection is not allowed']]);
}

if (str_contains($query, '__typename')) {
    gql_json(['__typename' => 'query']);
}

if (str_contains($query, '__schema')) {
    gql_json([
        '__schema' => [
            'queryType' => ['name' => 'Query'],
            'mutationType' => ['name' => 'Mutation'],
            'types' => [
                [
                    'name' => 'Query',
                    'fields' => [
                        ['name' => 'getUser'],
                    ],
                ],
                [
                    'name' => 'Mutation',
                    'fields' => [
                        ['name' => 'deleteOrganizationUser'],
                    ],
                ],
            ],
        ],
    ]);
}

if (str_contains($query, 'getUser')) {
    $id = null;

    if (preg_match(
        '/getUser\s*\([^)]*id\s*:\s*(\d+)/i',
        $query,
        $match
    )) {
        $id = $match[1];
    }

    if ($id === null && isset($variables['id'])) {
        $id = (string) $variables['id'];
    }

    $record = $id === null ? null : (users()[$id] ?? null);
    gql_json(['getUser' => $record]);
}

if (str_contains($query, 'deleteOrganizationUser')) {
    $id = null;

    if (preg_match(
        '/deleteOrganizationUser\s*\([^)]*id\s*:\s*(\d+)/i',
        $query,
        $match
    )) {
        $id = $match[1];
    }

    if ($id === null && isset($variables['input']['id'])) {
        $id = (string) $variables['input']['id'];
    }

    $all = users();

    if ($id === '3' && isset($all[$id])) {
        unset($all[$id]);
        save_users($all);
        file_put_contents(SOLVED_FILE, 'solved');

        gql_json([
            'deleteOrganizationUser' => [
                'user' => ['id' => 3],
            ],
        ]);
    }

    gql_json([
        'deleteOrganizationUser' => [
            'user' => null,
        ],
    ]);
}

gql_json(errors: [['message' => 'Field not found']]);
