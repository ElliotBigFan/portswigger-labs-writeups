<?php
// Secure reference: do not expose destructive schema fields to unauthenticated
// callers, and apply authorization inside every resolver.
if (!isset($_SESSION['user_id'])) {
    http_response_code(401);
    exit('Authentication required');
}
// The deleteOrganizationUser resolver must verify the caller's organization and role
// before changing any record. Introspection policy is not an access-control boundary.
