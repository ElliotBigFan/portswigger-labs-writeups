/*
 * HTMLJanitor — a minimal client-side HTML sanitizer (VULNERABLE version)
 *
 * This is a simplified reimplementation of the HTMLJanitor library pattern
 * that was vulnerable to DOM clobbering (CVE-style bug used in the
 * PortSwigger lab "Clobbering DOM attributes to bypass HTML filters").
 *
 * The sanitizer walks every element in a container and strips dangerous
 * attributes (event handlers like onfocus, onerror, onclick, etc.).
 *
 * VULNERABILITY:
 *   The filter iterates over `element.attributes` using a for-loop with
 *   `element.attributes.length` as the bound. If an attacker injects
 *   `<input id="attributes">` (or `<input name="attributes">`) INSIDE
 *   the same element (e.g. a <form>), the browser's DOM clobbering
 *   mechanism shadows the native `attributes` property with the
 *   attacker-controlled element. The clobbered object has no numeric
 *   `length`, so the for-loop `for (let i = 0; i < attrs.length; i++)`
 *   never executes — every attribute passes through unsanitized.
 *
 * This lets the attacker smuggle `onfocus=print()` past the filter.
 */

(function (global) {
    'use strict';

    // Attributes considered dangerous (event handlers + a few others).
    var BLOCKED_ATTRS = [
        'onfocus', 'onblur', 'onclick', 'ondblclick', 'onmousedown',
        'onmouseup', 'onmouseover', 'onmouseout', 'onmousemove',
        'onkeydown', 'onkeyup', 'onkeypress', 'onload', 'onerror',
        'onsubmit', 'onchange', 'oninput', 'onreset', 'onselect',
        'onabort', 'oncanplay', 'oncanplaythrough', 'ondurationchange',
        'onemptied', 'onended', 'onloadeddata', 'onloadedmetadata',
        'onloadstart', 'onpause', 'onplay', 'onplaying', 'onprogress',
        'onratechange', 'onseeked', 'onseeking', 'onstalled', 'onsuspend',
        'ontimeupdate', 'onvolumechange', 'onwaiting', 'oncopy', 'oncut',
        'onpaste', 'ondrag', 'ondragend', 'ondragenter', 'ondragleave',
        'ondragover', 'ondragstart', 'ondrop', 'onscroll', 'onwheel',
        'onanimationstart', 'onanimationend', 'onanimationiteration',
        'ontransitionend', 'oncontextmenu', 'onauxclick', 'onfocusin',
        'onfocusout', 'onpointerdown', 'onpointerup', 'onpointermove',
        'onpointerover', 'onpointerout', 'onpointerenter', 'onpointerleave',
        'onpointercancel', 'ontouchstart', 'ontouchend', 'ontouchmove',
        'ontouchcancel', 'onmessage', 'onoffline', 'ononline', 'onpopstate',
        'onstorage', 'onunload', 'onbeforeunload', 'onhashchange',
        'onpageshow', 'onpagehide', 'onbeforeprint', 'onafterprint',
        'onlanguagechange', 'onrejectionhandled', 'onunhandledrejection'
    ];

    // Tags that are completely stripped.
    var BLOCKED_TAGS = ['script', 'iframe', 'object', 'embed', 'applet'];

    /**
     * Sanitize a DOM element in-place: remove dangerous tags and attributes.
     *
     * VULNERABLE: uses `element.attributes` in a for-loop, which can be
     * clobbered by a child element with id/name="attributes".
     */
    function sanitizeElement(element) {
        // Remove blocked tags entirely.
        var blocked = element.querySelectorAll(BLOCKED_TAGS.join(','));
        for (var b = 0; b < blocked.length; b++) {
            blocked[b].parentNode.removeChild(blocked[b]);
        }

        // Walk all descendant elements and strip dangerous attributes.
        // VULNERABILITY: `el.attributes` can be clobbered by a child
        // <input id="attributes"> or <input name="attributes">.
        // When clobbered, `el.attributes` is an HTMLInputElement (or a
        // collection of elements), which has no numeric `.length`, so
        // the for-loop below never runs — all attributes survive.
        var allElements = element.querySelectorAll('*');
        // Include the root element itself.
        var elements = [element];
        for (var i = 0; i < allElements.length; i++) {
            elements.push(allElements[i]);
        }

        for (var e = 0; e < elements.length; e++) {
            var el = elements[e];

            // --- VULNERABLE CODE ---
            // Using el.attributes directly. If a child element has
            // id="attributes" or name="attributes", the browser's
            // named-property access on the form element returns that
            // child instead of the NamedNodeMap, breaking the loop.
            var attrs = el.attributes;
            for (var a = 0; a < attrs.length; a++) {
                var attrName = attrs[a].name.toLowerCase();
                if (BLOCKED_ATTRS.indexOf(attrName) !== -1) {
                    el.removeAttribute(attrs[a].name);
                }
                // Also strip javascript: URLs in href/src.
                if ((attrName === 'href' || attrName === 'src') &&
                    attrs[a].value.toLowerCase().indexOf('javascript:') === 0) {
                    el.removeAttribute(attrs[a].name);
                }
            }
            // --- END VULNERABLE CODE ---
        }
    }

    /**
     * Sanitize an HTML string and return a cleaned DOM element.
     * The caller should insert the returned element into the document.
     */
    function sanitize(html) {
        var container = document.createElement('div');
        container.innerHTML = html;
        sanitizeElement(container);
        return container;
    }

    // Expose globally (mimics a real library loaded via <script src>).
    global.HTMLJanitor = {
        sanitize: sanitize,
        sanitizeElement: sanitizeElement
    };
})(window);
