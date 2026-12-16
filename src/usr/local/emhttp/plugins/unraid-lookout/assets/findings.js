/* Lookout, Findings tab. Every value from the logs reaches the page as text (textContent). */
(function() {
    "use strict";

    var root = document.getElementById('lookout-app');
    if (!root || root.getAttribute('data-started')) return;
    root.setAttribute('data-started', '1');
    var currentFindings = [];
    var daemonIsRunning = false;
    var muted = [];
    var currentFilter = { severity: 'all', category: 'all', source: 'all', showAck: false };

    function el(id) { return document.getElementById(id); }

    // Findings are stored in UTC; the log lines beside them are in local time.
    function localTime(iso) {
        var d = new Date(iso);
        if (isNaN(d)) return String(iso).substring(0, 19);
        var p = function(n) { return (n < 10 ? '0' : '') + n; };
        return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
    }

    function makeEl(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text) e.textContent = text;
        return e;
    }

    var ajaxURL = '/plugins/unraid-lookout/include/ajax.php';

    // What the user asked for, for the message when the request fails.
    function actionName(action, extra) {
        if (action === 'daemonControl') return extra.cmd === 'restart' ? 'Reload rules' : (extra.cmd === 'stop' ? 'Stop daemon' : 'Start daemon');
        if (action === 'mute') return extra.off ? 'Unmute' : 'Mute';
        return { acknowledge: 'Acknowledge', acknowledgeAll: 'Acknowledge all', clearFindings: 'Clear findings' }[action] || action;
    }

    // Resolves with the endpoint's JSON answer. A failed request, or an answer that is not that JSON (a login page
    // after the session ended), is a failure: the 10-second refresh rejects and its caller stays quiet; for every
    // other action the reason is shown here, once for all callers, and the promise stays pending so that no
    // caller's success step runs.
    function postAction(action, extra) {
        var data = {action: action};
        if (extra) { for (var k in extra) data[k] = extra[k]; }
        return new Promise(function(resolve, reject) {
            function failed(xhr) {
                if (action === 'getFindings') { reject(xhr); return; }
                var why = xhr && xhr.refused ? xhr.refused
                    : xhr && xhr.notJson ? 'the answer was not the expected one (the session may have ended: reload the page)'
                    : (xhr && xhr.status ? 'the server answered HTTP ' + xhr.status : 'no answer from the server');
                note(null, actionName(action, extra || {}) + ' failed: ' + why + '.');
            }
            $.post(ajaxURL, data).then(function(d) {
                if (!d || typeof d !== 'object') failed({ notJson: true });
                // the endpoint refused (it could not write): a failure with its reason, not a success. An ok:false
                // without an error text (daemonControl) carries its own output, which the caller shows.
                else if (d.ok === false && d.error) failed({ refused: String(d.error) });
                else resolve(d);
            }, failed);
        });
    }

    function populateFilterOptions() {
        var cats = {}, sources = {};
        currentFindings.forEach(function(f) { cats[f.category] = 1; sources[f.log_source] = 1; });

        var catSel = el('filter-category');
        while (catSel.options.length > 1) catSel.remove(1);
        Object.keys(cats).sort().forEach(function(c) {
            var o = document.createElement('option'); o.value = c; o.textContent = c; catSel.appendChild(o);
        });

        var srcSel = el('filter-source');
        while (srcSel.options.length > 1) srcSel.remove(1);
        Object.keys(sources).sort().forEach(function(s) {
            var o = document.createElement('option'); o.value = s; o.textContent = s; srcSel.appendChild(o);
        });
    }

    // One row per rule, source and message: the same message seen again after the dedup window, and every missing file
    // of one VM, are one row with how often and since when. The members are newest first.
    function groupFindings(list) {
        var groups = [], byKey = {};
        list.forEach(function(f) {
            var k = [f.rule_id, f.log_source, f.vm ? 'vm:' + f.vm : (f.dedup_key || f.id)].join('\u0000');
            if (!byKey[k]) { byKey[k] = { members: [] }; groups.push(byKey[k]); }
            byKey[k].members.push(f);
        });
        var when = function(f) { return String(f.last_seen || f.timestamp || ''); };
        groups.forEach(function(g) {
            g.members.sort(function(a, b) { return when(b).localeCompare(when(a)); });
            g.f = g.members[0];
            g.count = g.members.reduce(function(n, m) { return n + (m.repeat_count > 0 ? m.repeat_count : 1); }, 0);
            g.first = g.members.reduce(function(t, m) { var x = String(m.timestamp || m.last_seen || ''); return x < t ? x : t; }, when(g.f));
            g.lines = {}; g.members.forEach(function(m) { g.lines[m.dedup_key || m.log_line] = 1; });
            g.acked = g.members.every(function(m) { return m.acknowledged; });
            g.flood = g.members.some(function(m) { return m.flood; });
        });
        groups.sort(function(a, b) { return when(b.f).localeCompare(when(a.f)); });
        return groups;
    }

    function renderFindings() {
        var tbody = el('findings-body');
        while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

        var filtered = groupFindings(currentFindings.filter(function(f) {
            if (!currentFilter.showAck && f.acknowledged) return false;
            if (currentFilter.severity !== 'all' && f.severity !== currentFilter.severity) return false;
            if (currentFilter.category !== 'all' && f.category !== currentFilter.category) return false;
            if (currentFilter.source !== 'all' && f.log_source !== currentFilter.source) return false;
            return true;
        }));

        if (filtered.length === 0) {
            var tr = document.createElement('tr');
            var td = document.createElement('td');
            td.setAttribute('colspan', '5');
            td.className = 'lk-empty';
            td.textContent = 'No findings match the current filters.';
            tr.appendChild(td);
            tbody.appendChild(tr);
            updateCounts();
            return;
        }

        filtered.forEach(function(g) {
            var f = g.f;
            var tr = document.createElement('tr');
            tr.className = 'lk-sev-' + f.severity + (g.acked ? ' lk-ack' : '');

            var tdSev = document.createElement('td');
            var badge = makeEl('span', 'lk-sev-badge lk-sev-badge-' + f.severity, f.severity.toUpperCase());
            tdSev.appendChild(badge);
            tr.appendChild(tdSev);

            var tdTime = makeEl('td', 'lk-ts');
            var ts = localTime(f.last_seen || f.timestamp);
            tdTime.appendChild(document.createTextNode(ts));
            if (g.count > 1) {
                var rpt = makeEl('span', 'lk-repeat', 'x' + g.count);
                tdTime.appendChild(document.createTextNode(' '));
                tdTime.appendChild(rpt);
            }
            tr.appendChild(tdTime);

            var tdName = document.createElement('td');
            tdName.appendChild(makeEl('strong', null, f.name));
            if (f.description) tdName.appendChild(makeEl('div', 'lk-desc', f.description));
            if (f.recommendation) {
                var rec = makeEl('div', 'lk-rec');
                rec.appendChild(makeEl('span', 'lk-rec-label', 'What to do: '));
                rec.appendChild(document.createTextNode(f.recommendation));
                tdName.appendChild(rec);
            }
            var seenDrive = {};
            g.members.forEach(function(m) {
                (m.drives || []).forEach(function(d) {
                    var text = d.missing ? d.name + ' was ' + d.label + ' (not on the server now)' : d.name + ' is ' + d.label;
                    if (seenDrive[text]) return;
                    seenDrive[text] = 1;
                    var dr = makeEl('div', 'lk-drive');
                    dr.appendChild(makeEl('span', 'lk-rec-label', 'Drive: '));
                    dr.appendChild(document.createTextNode(text));
                    tdName.appendChild(dr);
                });
            });
            if (f.vm) {
                var vm = makeEl('div', 'lk-drive');
                vm.appendChild(makeEl('span', 'lk-rec-label', 'VM: '));
                vm.appendChild(document.createTextNode(f.vm));
                tdName.appendChild(vm);
            }
            if (g.members.length > 1) {
                var nLines = Object.keys(g.lines).length;
                tdName.appendChild(makeEl('div', 'lk-group', g.members.length + ' entries' + (nLines > 1 ? ' with ' + nLines + ' different log lines' : ' of the same log line')
                    + ', first ' + localTime(g.first) + ', last ' + localTime(f.last_seen || f.timestamp)));
            }
            var where = [f.category, f.setting_path, f.config_file].filter(Boolean).join(' · ');
            if (where) tdName.appendChild(makeEl('div', 'lk-setting', where));
            tr.appendChild(tdName);

            tr.appendChild(makeEl('td', null, f.log_source + (g.flood ? ' (flood)' : '')));

            var tdAct = document.createElement('td');
            if (!g.acked) {
                var ackBtn = makeEl('button', 'lk-btn lk-btn-xs', 'Ack');
                if (g.members.length > 1) ackBtn.title = 'Acknowledge all ' + g.members.length + ' entries of this row';
                ackBtn.addEventListener('click', (function(ids) {
                    return function() { acknowledgeOne(ids); };
                })(g.members.filter(function(m) { return !m.acknowledged; }).map(function(m) { return m.id; })));
                tdAct.appendChild(ackBtn);
                tdAct.appendChild(document.createTextNode(' '));
            }
            var logBtn = makeEl('button', 'lk-btn lk-btn-xs', 'Log');
            logBtn.title = g.members.length > 1 ? 'Show the log lines' : 'Show log line';
            var shown = {}, lines = [];
            g.members.forEach(function(m) { var k = m.dedup_key || m.log_line; if (!shown[k]) { shown[k] = 1; lines.push(m.log_line); } });
            logBtn.addEventListener('click', (function(lines, row) {
                return function() {
                    var next = row.nextSibling;
                    if (next && next.className === 'lk-logrow') { next.parentNode.removeChild(next); return; }
                    var r = document.createElement('tr');
                    r.className = 'lk-logrow';
                    var c = makeEl('td');
                    if (lines.length === 1) c.textContent = lines[0];
                    else lines.slice(0, 20).forEach(function(l) { c.appendChild(makeEl('div', null, l)); });
                    if (lines.length > 20) c.appendChild(makeEl('div', null, '+' + (lines.length - 20) + ' more'));
                    c.setAttribute('colspan', '5');
                    r.appendChild(c);
                    row.parentNode.insertBefore(r, row.nextSibling);
                };
            })(lines, tr));
            tdAct.appendChild(logBtn);
            tdAct.appendChild(document.createTextNode(' '));
            var isMuted = muted.indexOf(f.rule_id) >= 0;
            var muteBtn = makeEl('button', 'lk-btn lk-btn-xs', isMuted ? 'Unmute' : 'Mute');
            muteBtn.title = 'Notifications for this rule. The finding is still listed.';
            muteBtn.addEventListener('click', (function(rule, off) {
                return function() { postAction('mute', off ? { rule: rule, off: 1 } : { rule: rule }).then(refreshFindings); };
            })(f.rule_id, isMuted));
            tdAct.appendChild(muteBtn);
            tr.appendChild(tdAct);

            tbody.appendChild(tr);
        });

        updateCounts();
    }

    // rows, as the list shows them, that have an entry not acknowledged yet
    function updateCounts() {
        var counts = { critical: 0, warning: 0, info: 0 };
        var unack = 0;
        groupFindings(currentFindings.filter(function(f) { return !f.acknowledged; })).forEach(function(g) {
            counts[g.f.severity] = (counts[g.f.severity] || 0) + 1; unack++;
        });
        el('count-critical').textContent = counts.critical;
        el('count-warning').textContent = counts.warning;
        el('count-info').textContent = counts.info;
        el('count-total').textContent = unack;
    }

    function applyFilters() {
        currentFilter.severity = el('filter-severity').value;
        currentFilter.category = el('filter-category').value;
        currentFilter.source = el('filter-source').value;
        currentFilter.showAck = el('filter-show-ack').checked;
        renderFindings();
    }

    function refreshFindings() {
        postAction('getFindings').then(function(data) {
            currentFindings = data.findings || [];
            muted = data.muted || [];
            showStatus(data.status);
            populateFilterOptions();
            renderFindings();
        }).catch(function() {});
    }

    function acknowledgeOne(ids) {
        postAction('acknowledge', { id: ids.join(',') }).then(function() {
            currentFindings.forEach(function(f) { if (ids.indexOf(f.id) >= 0) f.acknowledged = true; });
            renderFindings();
        });
    }

    // Event listeners
    el('filter-severity').addEventListener('change', applyFilters);
    el('filter-category').addEventListener('change', applyFilters);
    el('filter-source').addEventListener('change', applyFilters);
    el('filter-show-ack').addEventListener('change', applyFilters);

    el('card-critical').addEventListener('click', function() { el('filter-severity').value = 'critical'; applyFilters(); });
    el('card-warning').addEventListener('click', function() { el('filter-severity').value = 'warning'; applyFilters(); });
    el('card-info').addEventListener('click', function() { el('filter-severity').value = 'info'; applyFilters(); });
    el('card-total').addEventListener('click', function() { el('filter-severity').value = 'all'; applyFilters(); });

    el('btn-ack-all').addEventListener('click', function() {
        if (!confirm('Acknowledge all findings?')) return;
        postAction('acknowledgeAll').then(function() {
            currentFindings.forEach(function(f) { f.acknowledged = true; });
            renderFindings();
        });
    });

    el('btn-clear').addEventListener('click', function() {
        if (!confirm('Clear ALL findings? This cannot be undone.')) return;
        postAction('clearFindings').then(function() { currentFindings = []; renderFindings(); });
    });

    function note(data, fallback) {
        el('lk-note').textContent = (data && (data.output || data.error)) || fallback;
    }

    function showStatus(s) {
        if (!s) return;
        daemonIsRunning = !!s.running;
        var d = el('lk-daemon');
        d.textContent = (s.running ? '\u25CF Running' : '\u25CB Stopped');
        d.className = 'lk-daemon-status ' + (s.running ? 'lk-running' : 'lk-stopped');
        var bad = (s.rules_bad || []).length;
        el('lk-rules').textContent = s.rules + ' rules loaded' + (bad ? ', ' + bad + ' could not be read' : '');
        el('btn-daemon').textContent = (s.running ? 'Stop' : 'Start') + ' Daemon';
    }

    el('btn-daemon').addEventListener('click', function() {
        postAction('daemonControl', { cmd: daemonIsRunning ? 'stop' : 'start' }).then(function(data) {
            note(data, data.ok ? 'Done.' : 'Failed.');
            refreshFindings();
        });
    });

    el('btn-reload').addEventListener('click', function() {
        postAction('daemonControl', { cmd: 'restart' }).then(function(data) {
            note(data, data.ok ? 'Rules reloaded.' : 'Failed.');
            refreshFindings();
        });
    });

    // Init
    refreshFindings();
    setInterval(refreshFindings, 10000);
})();
