/*
 * loadCommentsWithDomClobbering.js — VULNERABLE version
 *
 * This file is loaded on every blog post page. It renders comments
 * and sets a default avatar image using a dangerous pattern:
 *
 *   let defaultAvatar = window.defaultAvatar || {avatar: '...default...'};
 *
 * DOM CLOBBERING VULNERABILITY:
 *   The `window.defaultAvatar || ...` pattern means if an attacker can
 *   create a global variable named `defaultAvatar` via DOM clobbering
 *   (using anchor tags with id="defaultAvatar"), the logical OR will
 *   use the clobbered value instead of the default object.
 *
 *   Two anchor tags with the same id are grouped into an HTMLCollection.
 *   The `name` attribute on the second anchor creates a named property
 *   on that collection. So:
 *
 *     <a id=defaultAvatar>
 *     <a id=defaultAvatar name=avatar href="cid:&quot;onerror=alert(1)//">
 *
 *   creates window.defaultAvatar.avatar === 'cid:"onerror=alert(1)//'
 *
 *   When this value is assigned to an <img src=...>, the cid: protocol
 *   allows the embedded double-quote to break out of the attribute,
 *   injecting an onerror handler: <img src="cid:" onerror=alert(1)//">
 */

(function() {
    // --- VULNERABLE PATTERN ---
    // Using window.defaultAvatar || default means DOM clobbering can
    // inject a malicious object that shadows the default.
    let defaultAvatar = window.defaultAvatar || {avatar: '/resources/images/avatarDefault.svg'};
    // --- END VULNERABLE PATTERN ---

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

        // Avatar image — uses the (potentially clobbered) defaultAvatar.avatar
        // defaultAvatar is an HTMLCollection (from DOM clobbering via <a id=defaultAvatar>).
        // Accessing .avatar on the collection returns the named anchor element.
        // We need its href attribute value, which contains the cid: payload.
        var avatarElement = defaultAvatar.avatar;
        var avatarUrl;
        if (avatarElement && avatarElement.href) {
            // DOM-clobbered: use the href from the clobbered anchor
            avatarUrl = avatarElement.href;
        } else if (avatarElement && typeof avatarElement === 'string') {
            avatarUrl = avatarElement;
        } else {
            // Default: use the safe default avatar
            avatarUrl = (defaultAvatar && defaultAvatar.avatar) || '/resources/images/avatarDefault.svg';
        }

        // Build the img element via innerHTML so the browser's HTML parser
        // processes the cid:"... payload. The embedded double-quote in the
        // cid: URL breaks out of the src attribute, creating an onerror
        // attribute that calls alert(1).
        //   Input:  <img class="avatar" src="cid:"onerror=alert(1)//" alt="avatar">
        //   Parsed: <img class="avatar" src="cid:" onerror="alert(1)//" alt="avatar">
        var imgHtml = '<img class="avatar" src="' + avatarUrl + '" alt="avatar">';
        var tempDiv = document.createElement('div');
        tempDiv.innerHTML = imgHtml;
        var img = tempDiv.firstChild;

        var authorP = document.createElement('p');
        authorP.className = 'comment-author';
        authorP.textContent = comment.author || 'Anonymous';

        var bodyP = document.createElement('p');
        bodyP.className = 'comment-body';
        // Comments are sanitized server-side with DOMPurify before storage,
        // but the avatar src is NOT sanitized — it comes from defaultAvatar.
        bodyP.innerHTML = comment.body;

        commentDiv.appendChild(img);
        commentDiv.appendChild(authorP);
        commentDiv.appendChild(bodyP);
        commentsContainer.appendChild(commentDiv);
    }
})();
