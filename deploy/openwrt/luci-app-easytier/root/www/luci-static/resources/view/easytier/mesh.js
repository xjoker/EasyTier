'use strict';
'require view';
'require easytier.api as api';

function summarizeToml(text) {
	var src = text || '';
	function matchVal(re) {
		var m = src.match(re);
		return m ? m[1].trim() : '-';
	}
	var proxyProfiles = (src.match(/\[\[proxy_profile\]\]/g) || []).length;
	var zoneProxies = (src.match(/\[\[zone_proxy\]\]/g) || []).length;
	var hasDiscovery = /\[discovery\]/.test(src);
	var disableRelay = /disable_relay_data\s*=\s*true/.test(src);
	var catProxyPath = matchVal(/cat_proxy_config\s*=\s*"([^"]+)"/);
	var hostname = matchVal(/hostname\s*=\s*"([^"]+)"/);

	return [
		[ _('Hostname'), hostname ],
		[ _('Proxy Profiles'), String(proxyProfiles) ],
		[ _('Zone Proxies'), String(zoneProxies) ],
		[ _('Relay Data'), disableRelay ? _('Disabled') : _('Allowed') ],
		[ _('DNS Discovery'), hasDiscovery ? _('Enabled') : _('Off') ],
		[ _('CatProxy File'), catProxyPath ]
	];
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		api.ensureCss();
		return Promise.all([
			api.calls.getConfig(false),
			api.calls.routes()
		]);
	},

	render: function(initial) {
		var cfgResp = initial[0] || {};
		var routes = api.unwrapList(initial[1]);
		var revealed = false;

		var bannerEl = E('div', { 'class': 'et-banner', 'style': 'display:none' });
		var kpiEl = E('div', { 'class': 'et-kpi-row' });
		var editorEl = E('textarea', {
			'class': 'et-editor',
			'spellcheck': 'false'
		}, cfgResp.content || '');
		var revealBtn = E('button', { 'class': 'btn cbi-button' }, _('Reveal Secrets to Edit'));
		var saveBtn = E('button', { 'class': 'btn cbi-button-action' }, _('Validate, Save & Restart'));
		var saveOnlyBtn = E('button', { 'class': 'btn cbi-button' }, _('Validate & Save'));

		function renderSummary() {
			var items = summarizeToml(editorEl.value);
			L.dom.content(kpiEl, items.map(function(pair) {
				return E('div', { 'class': 'et-kpi' }, [
					E('div', { 'class': 'et-kpi-label' }, pair[0]),
					E('div', { 'class': 'et-kpi-val et-mono' }, pair[1])
				]);
			}));
		}

		function updateEditLock() {
			editorEl.readOnly = !revealed;
			saveBtn.disabled = !revealed;
			saveOnlyBtn.disabled = !revealed;
			revealBtn.textContent = revealed ? _('Mask Secrets') : _('Reveal Secrets to Edit');
		}

		revealBtn.addEventListener('click', function() {
			revealed = !revealed;
			api.calls.getConfig(revealed).then(function(res) {
				if (res && res.ok) {
					editorEl.value = res.content || '';
					renderSummary();
					updateEditLock();
					api.setBanner(bannerEl, revealed ? 'warn' : '',
						revealed ? _('Secrets revealed. Config is validated with --check-config before writing.') : '');
				}
			});
		});

		function doSave(restart) {
			if (!revealed) return;
			api.setBanner(bannerEl, '', _('Validating easytier.toml...'));
			api.calls.saveConfig(editorEl.value, restart).then(function(res) {
				if (!res || !res.ok) {
					api.setBanner(bannerEl, 'err', (res && res.error) || _('Config validation failed.'));
					return;
				}
				renderSummary();
				api.setBanner(bannerEl, 'ok',
					res.restarted
						? _('Validated, saved (0600), and restarted easytier-core.')
						: _('Validated and saved (0600).'));
			}).catch(function(err) {
				api.setBanner(bannerEl, 'err', String(err));
			});
		}

		saveBtn.addEventListener('click', function() { doSave(true); });
		saveOnlyBtn.addEventListener('click', function() { doSave(false); });

		renderSummary();
		updateEditLock();

		var routeRows = routes.length ? routes.map(function(r) {
			return E('tr', {}, [
				E('td', { 'class': 'et-mono' }, r.hostname || '-'),
				E('td', { 'class': 'et-mono' }, r.ipv4 || '-'),
				E('td', { 'class': 'et-mono' }, String(r.next_hop_hostname || r.next_hop_peer_id || '-')),
				E('td', {}, String(r.path_len !== undefined ? r.path_len : (r.cost || '-'))),
				E('td', {}, api.formatLatency(r.next_hop_lat || r.lat_ms)),
				E('td', { 'class': 'et-mono' }, Array.isArray(r.proxy_cidrs) ? r.proxy_cidrs.join(', ') : (r.proxy_cidrs || '-'))
			]);
		}) : [
			E('tr', {}, [ E('td', { 'colspan': '6', 'class': 'et-sub' }, _('No active mesh routes.')) ])
		];

		return E('div', { 'class': 'et-wb' }, [
			E('div', { 'class': 'et-bar' }, [
				E('div', { 'class': 'et-bar-group' }, [
					E('h2', { 'class': 'et-title' }, _('Mesh, Zone & Proxy Config')),
					E('span', { 'class': 'et-sub et-mono' }, cfgResp.path || '/etc/easytier/easytier.toml')
				]),
				E('div', { 'class': 'et-bar-group' }, [
					revealBtn,
					saveOnlyBtn,
					saveBtn
				])
			]),
			bannerEl,
			kpiEl,
			editorEl,
			E('div', { 'class': 'et-section-head' }, [
				E('h3', {}, _('Live OSPF / IX Route Table'))
			]),
			E('div', { 'class': 'et-table-wrap' }, [
				E('table', { 'class': 'et-table' }, [
					E('thead', {}, [
						E('tr', {}, [
							E('th', {}, _('Node')),
							E('th', {}, _('Virtual IP')),
							E('th', {}, _('Next Hop')),
							E('th', {}, _('Hops')),
							E('th', {}, _('Next Hop RTT')),
							E('th', {}, _('Proxy CIDRs'))
						])
					]),
					E('tbody', {}, routeRows)
				])
			])
		]);
	}
});
