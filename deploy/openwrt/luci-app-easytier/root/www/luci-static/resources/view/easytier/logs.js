'use strict';
'require view';
'require easytier.api as api';

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		api.ensureCss();
		return Promise.all([
			api.calls.logs(150),
			api.calls.securityAudit(),
			api.calls.vpnPortal()
		]);
	},

	render: function(initial) {
		var rawLogs = (initial[0] && initial[0].output) || '';
		var audit = initial[1] || {};
		var wgResp = initial[2] || {};

		var filterInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text et-mono',
			'placeholder': _('Filter logs (e.g. cat_proxy, pqc, relay, error)')
		});
		var linesSelect = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': '100' }, '100 lines'),
			E('option', { 'value': '250', 'selected': 'selected' }, '250 lines'),
			E('option', { 'value': '500' }, '500 lines')
		]);
		var logPre = E('pre', { 'class': 'et-pre' });

		function renderLogs() {
			var q = (filterInput.value || '').trim().toLowerCase();
			if (!q) {
				logPre.textContent = rawLogs || _('No easytier logs found.');
				return;
			}
			var filtered = rawLogs.split('\n').filter(function(line) {
				return line.toLowerCase().indexOf(q) !== -1;
			}).join('\n');
			logPre.textContent = filtered || _('No matching log lines.');
		}

		function refreshLogs() {
			api.calls.logs(Number(linesSelect.value || 150)).then(function(res) {
				rawLogs = (res && res.output) || '';
				renderLogs();
			});
		}

		filterInput.addEventListener('input', renderLogs);
		linesSelect.addEventListener('change', refreshLogs);
		renderLogs();

		function auditPill(ok, mode) {
			return E('span', { 'class': 'et-pill ' + (ok ? 'ok' : 'warn') },
				(ok ? 'OK' : 'CHECK') + ' (' + (mode || '-') + ')');
		}

		var dirAudit = audit.config_dir || {};
		var cfgAudit = audit.config_file || {};
		var catAudit = audit.catproxy_file || {};

		return E('div', { 'class': 'et-wb' }, [
			E('div', { 'class': 'et-bar' }, [
				E('div', { 'class': 'et-bar-group' }, [
					E('h2', { 'class': 'et-title' }, _('Logs, Guard & Security Audit'))
				]),
				E('div', { 'class': 'et-bar-group' }, [
					filterInput,
					linesSelect,
					E('button', { 'class': 'btn cbi-button-action', 'click': refreshLogs }, _('Refresh'))
				])
			]),
			logPre,
			E('div', { 'class': 'et-section-head' }, [
				E('h3', {}, _('Permission & Relay Guard Audit'))
			]),
			E('div', { 'class': 'et-table-wrap' }, [
				E('table', { 'class': 'et-table' }, [
					E('thead', {}, [
						E('tr', {}, [
							E('th', {}, _('Check')),
							E('th', {}, _('Path')),
							E('th', {}, _('Status'))
						])
					]),
					E('tbody', {}, [
						E('tr', {}, [
							E('td', {}, _('Config Directory (0700)')),
							E('td', { 'class': 'et-mono' }, dirAudit.path || '/etc/easytier'),
							E('td', {}, auditPill(dirAudit.compliant, dirAudit.mode))
						]),
						E('tr', {}, [
							E('td', {}, _('Main Config (0600)')),
							E('td', { 'class': 'et-mono' }, cfgAudit.path || '/etc/easytier/easytier.toml'),
							E('td', {}, auditPill(cfgAudit.compliant, cfgAudit.mode))
						]),
						E('tr', {}, [
							E('td', {}, _('CatProxy YAML (0600)')),
							E('td', { 'class': 'et-mono' }, catAudit.path || '/etc/easytier/cat-proxy/config.yaml'),
							E('td', {}, auditPill(catAudit.compliant, catAudit.mode))
						]),
						E('tr', {}, [
							E('td', {}, _('vnstat Relay Guard')),
							E('td', { 'class': 'et-mono' }, '/usr/bin/easytier-vnstat-guard'),
							E('td', {}, auditPill(Boolean(audit.vnstat_guard_installed), audit.vnstat_guard_installed ? 'installed' : 'absent'))
						])
					])
				])
			]),
			E('div', { 'class': 'et-section-head' }, [
				E('h3', {}, _('WireGuard VPN Portal'))
			]),
			E('pre', { 'class': 'et-pre' },
				(wgResp && wgResp.ok && wgResp.data)
					? JSON.stringify(wgResp.data, null, 2)
					: ((wgResp && wgResp.error) || _('WireGuard portal inactive.')))
		]);
	}
});
