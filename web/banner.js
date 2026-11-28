// Test-mode banner (C12). Included on every console page behind the login. In test mode the node runs against a test
// registry: nothing here is production data and keys named "test-*" are synthetic. Shows nothing in production.
(function () {
    var token = localStorage.getItem('dx_token');
    if (!token) return;
    fetch('/api/admin/partners', {
        method: 'POST',
        headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ _func: 'registry_status' })
    }).then(function (r) { return r.ok ? r.json() : null; }).then(function (s) {
        if (!s || s.mode !== 'test') return;
        var bar = document.createElement('div');
        bar.id = 'test-mode-banner';
        bar.setAttribute('role', 'status');
        bar.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:100;background:#b45309;color:#fff;font:700 11px/1 system-ui,sans-serif;' +
            'letter-spacing:.12em;text-transform:uppercase;text-align:center;padding:6px 12px;';
        bar.textContent = 'Test mode: this node uses a test registry. Data and keys here are not production.';
        document.body.appendChild(bar);
        document.body.style.paddingTop = '24px';
    }).catch(function () { /* the banner is advisory; never break a page */ });
})();
