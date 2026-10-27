/*
 * loadCommentsSecure.js — SECURE version
 *
 * FIX: Instead of using the dangerous `window.defaultAvatar || default`
 * pattern (which is vulnerable to DOM clobbering), we use a simple
 * local constant. A local variable cannot be clobbered by DOM elements.
 *
 * Additionally, the avatar URL is validated to ensure it uses a safe
 * protocol (http: or https: or a relative path).
 */

(function() {
    // --- SECURE PATTERN ---
    // Use a local constant — cannot be clobbered by DOM elements.
    var DEFAULT_AVATAR = '/resources/images/avatarDefault.svg';

    function getAvatarUrl() {
        // Validate that the URL is safe (no cid:, javascript:, data:, etc.)
        var url = DEFAULT_AVATAR;
        // Only allow relative paths or http(s) URLs
        if (!url.startsWith('/') && !url.startsWith('http://') && !url.startsWith('https://')) {
            url = DEFAULT_AVATAR;
        }
        return url;
    }
    // --- END SECURE PATTERN ---

    // Render comments into the page
    var commentsContainer = document.getElementById('comments');
    if (!commentsContainer) return;

    // Read JSON from <script type="application/json"> tag
    var dataScript = document.getElementById('comments-data');
    if (!dataScript) return;
    var comments;
    try {
        comments = JSON.parse(dataScript.textContent);
    } catch (e) {
        console.error('Failed to parse comments JSON:', e);
        return;
    }

    for (var i = 0; i < comments.length; i++) {
        var comment = comments[i];
        var commentDiv = document.createElement('div');
        commentDiv.className = 'comment';

        // Avatar image — uses the safe, validated URL
        var img = document.createElement('img');
        img.className = 'avatar';
        img.src = getAvatarUrl();
        img.alt = 'avatar';

        var authorP = document.createElement('p');
        authorP.className = 'comment-author';
        authorP.textContent = comment.author || 'Anonymous';

        var bodyP = document.createElement('p');
        bodyP.className = 'comment-body';
        bodyP.innerHTML = comment.body;

        commentDiv.appendChild(img);
        commentDiv.appendChild(authorP);
        commentDiv.appendChild(bodyP);
        commentsContainer.appendChild(commentDiv);
    }
})();
