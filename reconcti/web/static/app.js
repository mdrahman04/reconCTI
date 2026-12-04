/* reconCTI · Exposure Atlas front end. No framework, no build step. */
(function () {
  'use strict';
  var R = window.RECON = window.RECON || {};
  var SVGNS = 'http://www.w3.org/2000/svg';

  // ------------------------------------------------------------ helpers
  function $(s, el) { return (el || document).querySelector(s); }
  function $$(s, el) { return [].slice.call((el || document).querySelectorAll(s)); }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
    return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]; }); }
  function post(url, data) {
    return fetch(url, {method: 'POST', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': R.csrf},
      body: JSON.stringify(data || {})}).then(function (r) {
        if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); });
  }
  var toastTimer;
  function toast(msg) {
    var t = $('#toast'); if (!t) return;
    t.textContent = msg; t.style.display = 'block';
    clearTimeout(toastTimer); toastTimer = setTimeout(function () { t.style.display = 'none'; }, 3200);
  }
  function el(tag, attrs, parent) {
    var e = document.createElementNS(SVGNS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  R.toast = toast; R.post = post;

  // copy buttons
  document.addEventListener('click', function (e) {
    var b = e.target.closest('[data-copy]'); if (!b) return;
    var text = b.dataset.copy.split(',').map(function (s) { var n = $(s); return n ? n.textContent : ''; }).join('\n\n');
    (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(
      function () { toast('Copied'); }, function () { toast('Select the text and copy it'); });
  });

  // ------------------------------------------------------------ command palette (Ctrl/Cmd+K)
  var paletteItems = [];
  function basePaletteItems() {
    return $$('nav.main a').map(function (a) { return {k: 'page', label: a.textContent, href: a.getAttribute('href')}; });
  }
  R.addPalette = function (items) { paletteItems = paletteItems.concat(items); };
  (function palette() {
    var dlg = $('#palette'); if (!dlg) return;
    var input = $('input', dlg), list = $('ul', dlg), act = 0, shown = [];
    function render() {
      var q = input.value.trim().toLowerCase();
      shown = basePaletteItems().concat(paletteItems).filter(function (i) {
        return !q || (i.label + ' ' + i.k).toLowerCase().indexOf(q) >= 0; }).slice(0, 40);
      act = Math.min(act, Math.max(0, shown.length - 1));
      list.innerHTML = shown.map(function (i, n) {
        return '<li class="' + (n === act ? 'act' : '') + '"><a href="' + esc(i.href || '#') + '" data-n="' + n +
          '"><span class="k">' + esc(i.k) + '</span><span>' + esc(i.label) + '</span></a></li>'; }).join('') ||
        '<li><a href="#"><span class="k">-</span>No match</a></li>';
    }
    function go(i) {
      if (!i) return; dlg.close();
      if (i.run) i.run(); else if (i.href) location.href = i.href;
    }
    function open() { input.value = ''; act = 0; render(); dlg.showModal(); input.focus(); }
    document.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); open(); }
    });
    var btn = $('#open-palette'); if (btn) btn.addEventListener('click', open);
    input.addEventListener('input', function () { act = 0; render(); });
    input.addEventListener('keydown', function (e) {
      if (e.key === 'ArrowDown') { act = Math.min(act + 1, shown.length - 1); render(); e.preventDefault(); }
      if (e.key === 'ArrowUp') { act = Math.max(act - 1, 0); render(); e.preventDefault(); }
      if (e.key === 'Enter') { e.preventDefault(); go(shown[act]); }
    });
    list.addEventListener('click', function (e) {
      var a = e.target.closest('a[data-n]'); if (!a) return; e.preventDefault(); go(shown[+a.dataset.n]);
    });
    dlg.addEventListener('click', function (e) { if (e.target === dlg) dlg.close(); });
  })();

  // ------------------------------------------------------------ Atlas
  var NEEDS = {compromise: 1, violation: 1, unexpected: 1};
  var LABEL = {compromise: 'compromise', violation: 'violation', unexpected: 'unexpected', expected: 'allowed', not_you: 'not you'};

  R.atlas = function () {
    var D = JSON.parse($('#atlas-data').textContent);
    var svg = $('#graph'), state = {filter: 'all', sel: null, chain: null, sim: false, removed: {}};
    var nodes = {}, edgeEls = [];
    var runId = D.run;

    // tabs
    function tab(name) {
      $$('.tabs button').forEach(function (b) { b.setAttribute('aria-selected', b.dataset.tab === name ? 'true' : 'false'); });
      $$('.pane').forEach(function (p) { p.hidden = p.dataset.pane !== name; });
    }
    $$('.tabs button').forEach(function (b) { b.addEventListener('click', function () { tab(b.dataset.tab); }); });

    // ---------------- layout
    function layout() {
      var g = D.graph, box = svg.getBoundingClientRect();
      var W = Math.max(box.width, 360), H = Math.max(box.height, 460);
      svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
      svg.innerHTML = '';
      nodes = {}; edgeEls = [];
      var cx = W / 2, cy = H / 2 + 10, m = Math.min(W, H);
      var r1 = m * 0.17, r2 = m * 0.37;
      var attrs = g.attrs.slice(), hosts = g.hosts.filter(function (h) {
        return state.filter === 'all' || NEEDS[h.verdict]; });
      var visible = {}; hosts.forEach(function (h) { visible[h.id] = 1; });
      var ang = {};
      attrs.forEach(function (a, i) { ang[a.id] = -Math.PI / 2 + 2 * Math.PI * i / Math.max(attrs.length, 1); });
      // preferred angle of each host = circular mean of its attributes
      var hAttrs = {};
      g.edges.forEach(function (e) { (hAttrs[e.h] = hAttrs[e.h] || []).push(e.a); });
      hosts.forEach(function (h) {
        var sx = 0, sy = 0; (hAttrs[h.id] || []).forEach(function (a) { sx += Math.cos(ang[a]); sy += Math.sin(ang[a]); });
        h._pref = Math.atan2(sy, sx || 1e-6);
      });
      hosts.sort(function (a, b) { return a._pref - b._pref; });
      var n = hosts.length, off = 0;
      if (n) {
        var sx2 = 0, sy2 = 0;
        hosts.forEach(function (h, i) { var d = h._pref - 2 * Math.PI * i / n; sx2 += Math.cos(d); sy2 += Math.sin(d); });
        off = Math.atan2(sy2, sx2);
      }
      hosts.forEach(function (h, i) { h._a = off + 2 * Math.PI * i / Math.max(n, 1); });

      el('circle', {cx: cx, cy: cy, r: r1, fill: 'none', stroke: '#cfe0d6', 'stroke-dasharray': '2 4'}, svg);
      el('circle', {cx: cx, cy: cy, r: r2, fill: 'none', stroke: '#cfe0d6', 'stroke-dasharray': '2 4'}, svg);
      var gE = el('g', {}, svg), gN = el('g', {}, svg);

      // you -> attrs
      attrs.forEach(function (a) {
        var x = cx + r1 * Math.cos(ang[a.id]), y = cy + r1 * Math.sin(ang[a.id]);
        a._x = x; a._y = y;
        el('line', {x1: cx, y1: cy, x2: x, y2: y, stroke: '#0b0b0b', 'stroke-width': 1, opacity: .35}, gE);
      });
      hosts.forEach(function (h) {
        h._x = cx + r2 * Math.cos(h._a); h._y = cy + r2 * Math.sin(h._a);
      });
      var A = {}; attrs.forEach(function (a) { A[a.id] = a; });
      var Hm = {}; hosts.forEach(function (h) { Hm[h.id] = h; });
      g.edges.forEach(function (e) {
        if (!visible[e.h] || !A[e.a]) return;
        var a = A[e.a], h = Hm[e.h];
        var mx = (a._x + h._x) / 2 + (cx - (a._x + h._x) / 2) * 0.18, my = (a._y + h._y) / 2 + (cy - (a._y + h._y) / 2) * 0.18;
        var st = {compromise: ['#0b0b0b', 3.5, ''], violation: ['#0e5a36', 2.5, ''], unexpected: ['#0e5a36', 2, '5 4'],
                  expected: ['#cfe0d6', 1.6, ''], not_you: ['#cfe0d6', 1, '2 4']}[e.verdict] || ['#cfe0d6', 1, ''];
        var p = el('path', {d: 'M' + a._x + ',' + a._y + ' Q' + mx + ',' + my + ' ' + h._x + ',' + h._y,
                            fill: 'none', stroke: st[0], 'stroke-width': st[1], 'stroke-dasharray': st[2]}, gE);
        p._a = e.a; p._h = e.h; edgeEls.push(p);
      });
      // you
      var you = el('g', {class: 'node', transform: 'translate(' + cx + ',' + cy + ')'}, gN);
      el('rect', {x: -22, y: -14, width: 44, height: 28, fill: '#0b0b0b'}, you);
      var yt = el('text', {y: 5, 'text-anchor': 'middle', fill: '#fff', style: 'font:15px var(--pixel)'}, you); yt.textContent = 'you';
      // attrs
      attrs.forEach(function (a) {
        var gg = el('g', {class: 'node', transform: 'translate(' + a._x + ',' + a._y + ')', tabindex: 0, role: 'button',
                          'aria-label': a.label + ' (' + a.sub + ')'}, gN);
        var fill = a.verdict === 'compromise' ? '#0b0b0b' : (a.verdict === 'violation' ? '#0e5a36' : '#fff');
        el('rect', {x: -7, y: -7, width: 14, height: 14, fill: fill, stroke: '#0b0b0b', 'stroke-width': 2}, gg);
        var right = Math.cos(ang[a.id]) >= -0.1;
        var t = el('text', {class: 'node-label', x: right ? 12 : -12, y: -1, 'text-anchor': right ? 'start' : 'end'}, gg);
        t.textContent = a.label;
        var s = el('text', {class: 'node-sub', x: right ? 12 : -12, y: 12, 'text-anchor': right ? 'start' : 'end'}, gg);
        s.textContent = a.sub;
        gg._kind = 'attr'; gg._id = a.id; nodes['a:' + a.id] = gg;
        gg.addEventListener('mouseenter', function () { hover('a', a.id); });
        gg.addEventListener('mouseleave', function () { hover(null); });
        gg.addEventListener('click', function () { select({t: 'a', id: a.id}); });
      });
      // hosts
      hosts.forEach(function (h) {
        var size = 10 + Math.round((h.severity || 0) / 12);
        var gg = el('g', {class: 'node', transform: 'translate(' + h._x + ',' + h._y + ')', tabindex: 0, role: 'button',
                          'aria-label': h.id + ', ' + LABEL[h.verdict]}, gN);
        var sty = {compromise: ['#0b0b0b', '#0b0b0b', ''], violation: ['#0e5a36', '#0e5a36', ''],
                   unexpected: ['#fff', '#0e5a36', '3 2'], expected: ['#eaf3ee', '#9fc2ad', ''],
                   not_you: ['#fff', '#cfe0d6', '']}[h.verdict];
        el('rect', {x: -size / 2, y: -size / 2, width: size, height: size, fill: sty[0], stroke: sty[1],
                    'stroke-width': 2, 'stroke-dasharray': sty[2]}, gg);
        if (h.findings.some(function (f) { return f.new; }) && NEEDS[h.verdict])
          el('rect', {x: size / 2 + 2, y: -size / 2 - 4, width: 4, height: 4, fill: '#0e5a36'}, gg);
        var c = Math.cos(h._a), right = c >= 0;
        var t = el('text', {class: 'node-label', x: right ? size / 2 + 6 : -size / 2 - 6, y: 4,
                            'text-anchor': right ? 'start' : 'end'}, gg);
        t.textContent = h.id.length > 28 ? h.id.slice(0, 26) + '…' : h.id;
        if (h.verdict === 'expected' || h.verdict === 'not_you') t.setAttribute('style', 'font-weight:400;fill:#475a4f');
        gg._kind = 'host'; gg._id = h.id; nodes['h:' + h.id] = gg;
        gg.addEventListener('mouseenter', function () { hover('h', h.id); });
        gg.addEventListener('mouseleave', function () { hover(null); });
        gg.addEventListener('click', function () {
          if (state.sim) { toggleRemoved(h.id); } else { select({t: 'h', id: h.id}); }
        });
        gg.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); gg.dispatchEvent(new Event('click')); } });
      });
      paint();
    }

    // ---------------- highlight
    function related(t, id) {
      var set = {}; set[t + ':' + id] = 1;
      D.graph.edges.forEach(function (e) {
        if ((t === 'a' && e.a === id) || (t === 'h' && e.h === id)) { set['a:' + e.a] = 1; set['h:' + e.h] = 1; }
      });
      return set;
    }
    function chainSet(c) {
      var set = {};
      c.groups.forEach(function (g) { g.hosts.forEach(function (h) { set['h:' + h] = 1; });
                                      g.attrs.forEach(function (a) { set['a:' + a] = 1; }); });
      return set;
    }
    var hoverSet = null;
    function hover(t, id) { hoverSet = t ? related(t, id) : null; paint(); }
    function paint() {
      var focus = hoverSet || (state.sel ? related(state.sel.t, state.sel.id) : null) ||
                  (state.chain ? chainSet(state.chain) : null);
      Object.keys(nodes).forEach(function (k) {
        var n = nodes[k];
        n.classList.toggle('dim', !!focus && !focus[k]);
        n.classList.toggle('removed', n._kind === 'host' && !!state.removed[n._id]);
      });
      edgeEls.forEach(function (p) {
        var on = !focus || (focus['a:' + p._a] && focus['h:' + p._h]);
        p.classList.toggle('dim', !on);
        p.classList.toggle('removed', !!state.removed[p._h]);
      });
    }

    // ---------------- selection + detail
    function select(s) {
      state.sel = s; state.chain = null;
      $$('.chain').forEach(function (c) { c.classList.remove('sel'); });
      if (s && s.t === 'h') { showHost(s.id); tab('detail'); }
      paint();
    }
    svg.addEventListener('click', function (e) { if (e.target === svg) { state.sel = null; state.chain = null; paint(); } });

    function showHost(id) {
      var h = D.graph.hosts.filter(function (x) { return x.id === id; })[0]; if (!h) return;
      var attrs = {}; h.findings.forEach(function (f) { attrs[f.attr] = attrs[f.attr] || f.verdict; });
      var html = '<h3>' + esc(h.id) + '</h3><div style="font-size:12.5px;color:var(--muted)">' +
        esc((h.categories || []).join(', ') || 'no category') + '</div><ul>';
      h.findings.forEach(function (f) {
        html += '<li><span class="v ' + f.verdict + '">' + LABEL[f.verdict] + '</span><b style="white-space:nowrap">' + esc(f.attr) +
          '</b><a href="' + esc(f.url) + '" target="_blank" rel="noreferrer noopener" title="' + esc(f.url) + '">' + esc(f.url) + '</a>' +
          (f.new ? '<span class="new">new</span>' : '') + '</li>';
      });
      html += '</ul><div class="lbl">Decide for this site</div>';
      Object.keys(attrs).forEach(function (a) {
        html += '<div class="form-row" style="margin:6px 0"><span style="flex:1;min-width:0">' + esc(a) + '</span>' +
          '<button class="btn small" data-rule="allow" data-attr="' + esc(a) + '" data-host="' + esc(h.id) + '">Allow here</button>' +
          '<button class="btn small" data-rule="block" data-attr="' + esc(a) + '" data-host="' + esc(h.id) + '">Never here</button></div>';
      });
      html += '<div class="form-row"><a class="btn small primary" href="/request?run=' + runId + '&host=' + encodeURIComponent(h.id) +
        '">Draft removal request</a><a class="btn small ghost" href="/run/' + runId + '/findings">Full evidence</a></div>';
      $('#detail').innerHTML = html;
    }

    // ---------------- rule + task actions
    function reloadGraph(keepTab) {
      return fetch('/api/runs/' + runId + '/graph', {credentials: 'same-origin'}).then(function (r) { return r.json(); })
        .then(function (d) { D = d; layout(); renderTasks(); renderChains();
          if (state.sel && state.sel.t === 'h') showHost(state.sel.id); });
    }
    document.addEventListener('click', function (e) {
      var b = e.target.closest('[data-rule][data-host]'); if (!b) return;
      b.disabled = true;
      post('/api/rule', {run: runId, attr: b.dataset.attr || '', host: b.dataset.host, side: b.dataset.rule})
        .then(function (r) { toast(r.message || 'Saved'); return reloadGraph(); })
        .catch(function () { toast('Could not save that rule'); b.disabled = false; });
    });
    document.addEventListener('click', function (e) {
      var b = e.target.closest('[data-task]'); if (!b) return;
      b.disabled = true;
      post('/api/task', {run: runId, key: b.dataset.key, action: b.dataset.task}).then(function () {
        toast({done: 'Marked done', snooze: 'Snoozed for a week', not_you: 'Marked as not you', reopen: 'Reopened'}[b.dataset.task]);
        return reloadGraph();
      }).catch(function () { toast('Could not update that task'); b.disabled = false; });
    });

    var KIND = {secure: 'urgent · account', known: 'urgent · breach', remove: 'removal', decide: 'decide'};
    function renderTasks() {
      var open = D.tasks.filter(function (t) { return !t.state; }), closed = D.tasks.filter(function (t) { return t.state; });
      $('#n-open').textContent = open.length;
      var h = '';
      if (!open.length) h += '<div class="empty">Nothing needs you. Everything found is where you said it could be.</div>';
      open.forEach(function (t) {
        var k = esc(t.key), host = esc(t.host || ''), attr = esc(t.attr_id || '');
        var btns = '';
        if (t.kind === 'decide') {
          btns = '<button class="btn small primary" data-rule="allow" data-attr="' + attr + '" data-host="' + host + '">Allow here</button>' +
                 '<button class="btn small" data-rule="block" data-attr="' + attr + '" data-host="' + host + '">Never here</button>' +
                 '<button class="btn small ghost" data-task="not_you" data-key="' + k + '">Not me</button>';
        } else if (t.kind === 'remove') {
          btns = '<a class="btn small primary" href="/request?run=' + runId + '&host=' + encodeURIComponent(t.host) + '">Draft request</a>' +
                 '<button class="btn small" data-task="done" data-key="' + k + '">Done</button>';
        } else {
          btns = (t.kind === 'secure' ? '<a class="btn small primary" href="/pwcheck">Check a password</a>' : '') +
                 '<button class="btn small" data-task="done" data-key="' + k + '">Done</button>';
        }
        btns += '<button class="btn small ghost" data-task="snooze" data-key="' + k + '">Later</button>';
        h += '<div class="task" data-host="' + host + '"><span class="lbl">' + KIND[t.kind] +
          (t.chain_breaks ? ' · breaks ' + t.chain_breaks + ' chain' + (t.chain_breaks > 1 ? 's' : '') : '') + '</span>' +
          '<h4>' + esc(t.title) + '</h4><p>' + esc(t.body) + '</p><div class="row">' + btns + '</div></div>';
      });
      if (closed.length) {
        h += '<details><summary class="lbl" style="cursor:pointer">' + closed.length + ' closed</summary>';
        closed.forEach(function (t) {
          h += '<div class="task done"><span class="lbl">' + esc(t.state.replace('_', ' ')) + '</span><h4>' + esc(t.title) +
            '</h4><div class="row"><button class="btn small ghost" data-task="reopen" data-key="' + esc(t.key) + '">Reopen</button></div></div>';
        });
        h += '</details>';
      }
      $('#tasks').innerHTML = h;
      $$('#tasks .task[data-host]').forEach(function (c) {
        c.addEventListener('mouseenter', function () { if (c.dataset.host) hover('h', c.dataset.host); });
        c.addEventListener('mouseleave', function () { hover(null); });
      });
    }

    function renderChains() {
      var cs = D.graph.chains, h = '';
      if (!cs.length) h = '<div class="empty">No combination of what was found completes a known attack chain.</div>';
      cs.forEach(function (c, i) {
        h += '<div class="chain" data-i="' + i + '" tabindex="0" role="button"><h4>' + esc(c.title) + '</h4>' +
          '<div class="meta">' + esc(c.why) + '.</div>' +
          (c.only_expected ? '<div style="margin-top:6px"><span class="allowed-only">only from places you allowed</span></div>' : '') +
          '<div class="meta" style="margin-top:6px">Break it: remove your <b>' + esc(c.break_kinds.join(' / ')) + '</b> from ' +
          esc(c.break_hosts.slice(0, 3).join(', ')) + '</div>' +
          (c.techniques.length ? '<div class="meta" style="margin-top:4px">ATT&amp;CK ' + c.techniques.map(function (t) {
            return t.url ? '<a href="' + esc(t.url) + '" target="_blank" rel="noreferrer">' + esc(t.id) + '</a>' : esc(t.id); }).join(' · ') + '</div>' : '') +
          '<div class="row" style="margin-top:8px"><button class="btn small" data-sim="' + i + '" type="button">Simulate the fix</button></div></div>';
      });
      $('#chains').innerHTML = h;
      $$('.chain').forEach(function (n) {
        n.addEventListener('click', function (e) {
          if (e.target.closest('[data-sim]')) return;
          var c = cs[+n.dataset.i]; var was = state.chain === c;
          $$('.chain').forEach(function (x) { x.classList.remove('sel'); });
          state.sel = null; state.chain = was ? null : c; if (!was) n.classList.add('sel');
          paint();
        });
      });
      $$('[data-sim]').forEach(function (b) {
        b.addEventListener('click', function () {
          var c = cs[+b.dataset.sim]; state.chain = c; state.sel = null;
          $$('.chain').forEach(function (x) { x.classList.toggle('sel', x.dataset.i === b.dataset.sim); });
          setSim(true); state.removed = {};
          c.break_hosts.forEach(function (h) { state.removed[h] = 1; });
          updateSim();
        });
      });
    }

    // ---------------- removal simulation (client side only, changes nothing)
    function setSim(on) {
      state.sim = on; var b = $('#sim-toggle'); b.setAttribute('aria-pressed', on ? 'true' : 'false');
      b.classList.toggle('primary', on);
      if (!on) state.removed = {};
      updateSim();
    }
    function toggleRemoved(h) { if (state.removed[h]) delete state.removed[h]; else state.removed[h] = 1; updateSim(); }
    function updateSim() {
      var note = $('#sim-note');
      if (!state.sim) { note.hidden = true; paint(); return; }
      var cs = D.graph.chains, broken = cs.filter(function (c) {
        return c.groups.some(function (g) { return g.hosts.length && g.hosts.every(function (h) { return state.removed[h]; }); });
      }).length;
      var n = Object.keys(state.removed).length;
      note.hidden = false;
      note.textContent = n ? ('Removing from ' + n + ' site' + (n > 1 ? 's' : '') + ' breaks ' + broken + ' of ' + cs.length + ' chains')
                           : 'Click sites to remove your data there';
      paint();
    }
    $('#sim-toggle').addEventListener('click', function () { setSim(!state.sim); });
    $$('[data-filter]').forEach(function (b) {
      b.addEventListener('click', function () {
        state.filter = b.dataset.filter;
        $$('[data-filter]').forEach(function (x) { x.setAttribute('aria-pressed', x === b ? 'true' : 'false'); x.classList.toggle('primary', x === b); });
        layout();
      });
    });
    $('[data-filter="all"]').classList.add('primary');

    // ---------------- ask
    function ask(q) {
      if (!q) return;
      var box = $('#answers');
      box.insertAdjacentHTML('afterbegin', '<div class="panel soft"><div class="lbl">' + esc(q) + '</div><p class="a">…</p></div>');
      var p = $('.a', box);
      post('/api/ask', {q: q}).then(function (r) { p.textContent = r.answer; p.insertAdjacentHTML('afterend',
        '<div style="font-size:12px;color:var(--muted)">answered by ' + esc(r.source || 'rules') + '</div>'); })
        .catch(function () { p.textContent = 'Could not answer right now.'; });
    }
    $('#ask-form').addEventListener('submit', function (e) { e.preventDefault(); var i = $('input', e.target); ask(i.value.trim()); i.value = ''; });
    $$('[data-q]').forEach(function (b) { b.addEventListener('click', function () { ask(b.dataset.q); }); });

    // palette entries for sites and chains
    R.addPalette(D.graph.hosts.map(function (h) {
      return {k: LABEL[h.verdict], label: h.id, run: function () { select({t: 'h', id: h.id}); }}; }));
    R.addPalette(D.graph.chains.map(function (c) {
      return {k: 'chain', label: c.title, run: function () { tab('chains'); state.chain = c; paint(); }}; }));

    renderTasks(); renderChains(); layout();
    var rt; window.addEventListener('resize', function () { clearTimeout(rt); rt = setTimeout(layout, 150); });
  };

  // ------------------------------------------------------------ live scan + login / key prompts
  R.scan = function (runId) {
    var logEl = $('#log'), status = $('#scan-status'), promptEl = $('#prompt'), shownPrompt = null, tick = 0;
    var bars = $$('#scan-progress i');
    function renderPrompt(p) {
      var key = p ? p.type + ':' + p.id : null;
      if (key === shownPrompt) return;
      shownPrompt = key;
      if (!p) { promptEl.innerHTML = ''; return; }
      if (p.type === 'login') {
        promptEl.innerHTML = '<div class="prompt"><h3>' + esc(p.host) + ' needs a login</h3>' +
          '<p>Some pages on this site are behind a login. Log in to scan them, or skip the site.' +
          (p.strict_tos ? ' <b>This platform\'s terms forbid automated access; logging in may get your account restricted.</b>' : '') + '</p>' +
          '<div class="form-row"><button class="btn primary" data-m="browser">Log in in a browser window</button>' +
          '<button class="btn" data-m="form-show">Type username and password</button><button class="btn ghost" data-m="skip">Skip this site</button></div>' +
          '<form class="form-row" id="cred-form" hidden autocomplete="off"><input type="text" name="username" placeholder="Username or email" autocomplete="off">' +
          '<input type="password" name="password" placeholder="Password" autocomplete="off"><button class="btn primary">Log in once</button></form>' +
          '<p style="font-size:12.5px;color:var(--muted)">Used for this scan only and never saved. reconCTI only reads pages: it never posts, buys, downloads files or follows logout links.</p></div>';
        $$('[data-m]', promptEl).forEach(function (b) {
          b.addEventListener('click', function () {
            if (b.dataset.m === 'form-show') { $('#cred-form').hidden = false; $('#cred-form input').focus(); return; }
            answer({id: p.id, method: b.dataset.m});
          });
        });
        $('#cred-form').addEventListener('submit', function (e) {
          e.preventDefault(); var f = e.target;
          answer({id: p.id, method: 'form', username: f.username.value, password: f.password.value});
          f.password.value = ''; f.username.value = '';
        });
      } else if (p.type === 'api_key') {
        promptEl.innerHTML = '<div class="prompt"><h3>' + esc(p.label) + '</h3><p>This scan uses a paid or keyed service. Paste a key to use it for this scan only, or skip it. ' +
          'Get one at <a href="' + esc(p.where) + '" target="_blank" rel="noreferrer noopener">' + esc(p.where) + '</a>; to avoid this prompt, set <code>' + esc(p.env) + '</code>.</p>' +
          '<form class="form-row" id="key-form" autocomplete="off"><input type="password" name="value" placeholder="API key" autocomplete="off" style="flex:1;min-width:0">' +
          '<button class="btn primary">Use once</button><button class="btn ghost" type="button" id="key-skip">Skip</button></form></div>';
        $('#key-form').addEventListener('submit', function (e) { e.preventDefault(); var v = e.target.value.value; e.target.value.value = ''; answer({id: p.id, value: v}); });
        $('#key-skip').addEventListener('click', function () { answer({id: p.id, value: ''}); });
      } else if (p.type === 'browser_wait') {
        promptEl.innerHTML = '<div class="prompt"><h3>Log in to ' + esc(p.host) + ' in the browser window</h3>' +
          '<p>A browser window has opened on this computer. Log in there; reconCTI notices when you are done. If it doesn\'t, press the button.</p>' +
          '<button class="btn primary" id="bdone">I\'m logged in</button></div>';
        $('#bdone').addEventListener('click', function () { post('/api/runs/' + runId + '/browser-done').then(function () { toast('Continuing'); }); });
      }
    }
    function answer(a) {
      post('/api/runs/' + runId + '/answer', a).then(function (r) { toast(r.ok ? 'Sent to the scan' : 'That prompt has expired'); shownPrompt = null; promptEl.innerHTML = ''; });
    }
    function poll() {
      fetch('/api/runs/' + runId, {credentials: 'same-origin'}).then(function (r) { return r.json(); }).then(function (d) {
        var atBottom = logEl.scrollTop + logEl.clientHeight >= logEl.scrollHeight - 20;
        logEl.textContent = d.log || '';
        if (atBottom) logEl.scrollTop = logEl.scrollHeight;
        renderPrompt(d.prompt);
        tick++;
        if (d.status === 'running') {
          status.textContent = d.prompt ? 'Waiting for you…' : 'Scanning…';
          bars.forEach(function (b, i) { b.classList.toggle('on', ((i + tick) % 8) < 3); });
          setTimeout(poll, 1200);
        } else {
          bars.forEach(function (b) { b.classList.add('on'); });
          status.textContent = 'Finished: ' + d.status + '.';
          $('#stop-scan').hidden = true; $('#open-atlas').hidden = false; renderPrompt(null);
        }
      }).catch(function () { setTimeout(poll, 3000); });
    }
    $('#stop-scan').addEventListener('click', function () { post('/scan/' + runId + '/stop').then(function () { toast('Stopping after the current pages…'); }); });
    poll();
  };

  // ------------------------------------------------------------ live Recon case
  R.recon = function (caseId) {
    var logEl = $('#log'), status = $('#case-status'), bars = $$('#case-progress i'), tick = 0;
    function poll() {
      fetch('/api/recon/' + caseId, {credentials: 'same-origin'}).then(function (r) { return r.json(); }).then(function (d) {
        var atBottom = logEl.scrollTop + logEl.clientHeight >= logEl.scrollHeight - 20;
        logEl.textContent = d.log || '';
        if (atBottom) logEl.scrollTop = logEl.scrollHeight;
        tick++;
        if (d.status === 'running') {
          bars.forEach(function (b, i) { b.classList.toggle('on', ((i + tick) % 8) < 3); });
          setTimeout(poll, 1200);
        } else {
          status.textContent = 'Finished: ' + d.status + '. Loading the evidence…';
          setTimeout(function () { location.reload(); }, 600);
        }
      }).catch(function () { setTimeout(poll, 3000); });
    }
    $('#stop-case').addEventListener('click', function () {
      post('/recon/' + caseId + '/stop').then(function () { toast('Stopping after the current pages…'); });
    });
    poll();
  };

  // ------------------------------------------------------------ rules page
  R.rules = function () {
    function setChip(b, on) { b.setAttribute('aria-pressed', on ? 'true' : 'false'); b.textContent = b.textContent.replace(' ·suggested', ''); }
    document.addEventListener('click', function (e) {
      var b = e.target.closest('.chip.rule'); if (!b) return;
      var card = b.closest('[data-attr]'), on = b.getAttribute('aria-pressed') !== 'true';
      post('/api/rules/toggle', {attr: card.dataset.attr, rule: b.dataset.rule, side: b.dataset.side, on: on}).then(function (r) {
        setChip(b, on);
        // a rule can't be both allowed and blocked: reflect the server's lists
        $$('.chip.rule', card).forEach(function (c) {
          var list = c.dataset.side === 'allow' ? r.expected : r.forbidden;
          c.setAttribute('aria-pressed', list.indexOf(c.dataset.rule) >= 0 ? 'true' : 'false');
        });
        toast((on ? (b.dataset.side === 'allow' ? 'Allowed: ' : 'Never: ') : 'Removed: ') + b.dataset.rule);
      }).catch(function () { toast('Could not save'); });
    });
    $$('form.add-rule').forEach(function (f) {
      var side = 'allow';
      $$('button', f).forEach(function (b) { b.addEventListener('click', function () { side = b.dataset.side; }); });
      f.addEventListener('submit', function (e) {
        e.preventDefault(); var rule = f.rule.value.trim().toLowerCase(); if (!rule) return;
        var card = f.closest('[data-attr]');
        post('/api/rules/toggle', {attr: card.dataset.attr, rule: rule, side: side, on: true}).then(function () {
          toast('Saved'); location.reload(); }).catch(function () { toast('Could not save'); });
      });
    });
  };
})();
