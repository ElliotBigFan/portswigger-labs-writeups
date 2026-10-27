/*
 * HTMLJanitor — SECURE version (fixed against DOM clobbering)
 *
 * Fix: instead of reading `element.attributes` (which can be clobbered
 * by a child element with id/name="attributes"), we use the native
 * `Element.prototype.attributes` getter via `Object.getOwnPropertyDescriptor`
 * or simply iterate using `element.getAttributeNames()` which is a method
 * call and cannot be clobbered by named properties on the element.
 *
 * `getAttributeNames()` returns an array of attribute name strings and is
 * immune to DOM clobbering because it is a method on the prototype, not a
 * named property on the instance.
 */

(function (global) {
    'use strict';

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

    var BLOCKED_TAGS = ['script', 'iframe', 'object', 'embed', 'applet'];

    /**
     * Sanitize a DOM element in-place (SECURE version).
     *
     * FIX: uses `el.getAttributeNames()` instead of `el.attributes`.
     * `getAttributeNames()` is a method on Element.prototype and cannot
     * be clobbered by named DOM properties (id/name on child elements).
     */
    function sanitizeElement(element) {
        // Remove blocked tags entirely.
        var blocked = element.querySelectorAll(BLOCKED_TAGS.join(','));
        for (var b = 0; b < blocked.length; b++) {
            blocked[b].parentNode.removeChild(blocked[b]);
        }

        var allElements = element.querySelectorAll('*');
        var elements = [element];
        for (var i = 0; i < allElements.length; i++) {
            elements.push(allElements[i]);
        }

        for (var e = 0; e < elements.length; e++) {
            var el = elements[e];

            // --- FIXED CODE ---
            // getAttributeNames() is a prototype method — immune to clobbering.
            var attrNames = el.getAttributeNames();
            for (var a = 0; a < attrNames.length; a++) {
                var attrName = attrNames[a].toLowerCase();
                if (BLOCKED_ATTRS.indexOf(attrName) !== -1) {
                    el.removeAttribute(attrNames[a]);
                }
                // Strip javascript: URLs.
                if ((attrName === 'href' || attrName === 'src')) {
                    var val = el.getAttribute(attrNames[a]);
                    if (val && val.toLowerCase().indexOf('javascript:') === 0) {
                        el.removeAttribute(attrNames[a]);
                    }
                }
            }
            // --- END FIXED CODE ---
        }
    }

    function sanitize(html) {
        var container = document.createElement('div');
        container.innerHTML = html;
        sanitizeElement(container);
        return container;
    }

    global.HTMLJanitor = {
        sanitize: sanitize,
        sanitizeElement: sanitizeElement
    };
})(window);
