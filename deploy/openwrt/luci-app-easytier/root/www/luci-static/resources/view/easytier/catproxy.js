'use strict';
'require view';
'require easytier.api as api';

var DEFAULT_CATPROXY_YAML = [
	'enabled: true',
	'route-mode: nft_chnroute',
	'default-exit: us-exit',
	'',
	'dns:',
	'  listen: 0.0.0.0:1053',
	'  cn-upstream: [223.5.5.5:53, 119.29.29.29:53]',
	'  overseas-upstream: [1.1.1.1:53, 8.8.8.8:53]',
	'',
	'exit-groups:',
	'  us-exit:',
	'    nodes: [10.144.144.2]',
	'    fail-action: reject',
	'',
	'rules:',
	'  - INCLUDE,rules/10-custom.list',
	'  - GEOIP,CN,DIRECT,no-resolve',
	'  - MATCH,us-exit'
].join('\n');

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		api.ensureCss();
		return Promise.all([
			api.calls.getCatProxy(),
			api.calls.listRuleFiles()
		]);
	},

	render: function(initial) {
		var catResp = initial[0] || {};
		var filesResp = initial[1] || {};
		var ruleFiles = (filesResp.ok && Array.isArray(filesResp.files)) ? filesResp.files : [];
		var activeFile = '__yaml__';

		var bannerEl = E('div', { 'class': 'et-banner', 'style': 'display:none' });
		var explainInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text et-mono',
			'placeholder': _('Domain or IP to explain (e.g. openai.com, bilibili.com, 1.1.1.1)')
		});
		var explainOut = E('pre', { 'class': 'et-pre', 'style': 'display:none' });
		var tabsEl = E('div', { 'class': 'et-tabs' });
		var newFileWrap = E('div', { 'class': 'et-bar-group', 'style': 'display:none' });
		var newFileInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text et-mono',
			'placeholder': '20-ai.list'
		});
		var editorEl = E('textarea', {
			'class': 'et-editor',
			'spellcheck': 'false'
		}, catResp.exists ? (catResp.content || '') : DEFAULT_CATPROXY_YAML);

		function runExplain() {
			var target = (explainInput.value || '').trim();
			if (!target) return;
			explainOut.style.display = '';
			explainOut.textContent = _('Evaluating %s...').format(target);
			api.calls.explainTarget(target).then(function(res) {
				if (res && res.ok) {
					explainOut.textContent = res.output || '';
				} else {
					explainOut.textContent = 'ERROR: ' + ((res && res.error) || 'explain failed');
				}
			}).catch(function(err) {
				explainOut.textContent = 'ERROR: ' + String(err);
			});
		}

		explainInput.addEventListener('keydown', function(ev) {
			if (ev.key === 'Enter') {
				ev.preventDefault();
				runExplain();
			}
		});

		function selectFile(name) {
			activeFile = name;
			renderTabs();
			if (name === '__yaml__') {
				api.calls.getCatProxy().then(function(res) {
					editorEl.value = (res && res.exists) ? (res.content || '') : DEFAULT_CATPROXY_YAML;
				});
			} else {
				api.calls.getRuleFile(name).then(function(res) {
					editorEl.value = (res && res.ok) ? (res.content || '') : '';
				});
			}
		}

		function saveCurrent(reload) {
			api.setBanner(bannerEl, '', _('Validating & saving...'));
			var req = (activeFile === '__yaml__')
				? api.calls.saveCatProxy(editorEl.value, reload)
				: api.calls.saveRuleFile(activeFile, editorEl.value, reload);

			req.then(function(res) {
				if (!res || !res.ok) {
					api.setBanner(bannerEl, 'err', (res && res.error) || _('Validation failed.'));
					return;
				}
				api.setBanner(bannerEl, 'ok',
					res.reloaded
						? _('Saved and hot-reloaded via SIGHUP (zero connection drop).')
						: _('Saved and validated successfully.'));
				return api.calls.listRuleFiles().then(function(listRes) {
					if (listRes && listRes.ok && Array.isArray(listRes.files)) {
						ruleFiles = listRes.files;
						renderTabs();
					}
				});
			}).catch(function(err) {
				api.setBanner(bannerEl, 'err', String(err));
			});
		}

		function createNewRuleFile() {
			var name = (newFileInput.value || '').trim();
			if (!name) return;
			api.calls.saveRuleFile(name, '# Clash-compatible rules\n# DOMAIN-SUFFIX,example.com,us-exit\n', false).then(function(res) {
				if (!res || !res.ok) {
					api.setBanner(bannerEl, 'err', (res && res.error) || _('Invalid filename.'));
					return;
				}
				newFileInput.value = '';
				newFileWrap.style.display = 'none';
				return api.calls.listRuleFiles().then(function(listRes) {
					if (listRes && listRes.ok && Array.isArray(listRes.files))
						ruleFiles = listRes.files;
					selectFile(name);
					api.setBanner(bannerEl, 'ok', _('Created %s.').format(name));
				});
			});
		}

		L.dom.content(newFileWrap, [
			newFileInput,
			E('button', { 'class': 'btn cbi-button-action', 'click': createNewRuleFile }, _('Create')),
			E('button', { 'class': 'btn cbi-button', 'click': function() { newFileWrap.style.display = 'none'; } }, _('Cancel'))
		]);

		function renderTabs() {
			var buttons = [
				E('button', {
					'class': 'et-tab' + (activeFile === '__yaml__' ? ' active' : ''),
					'click': function() { selectFile('__yaml__'); }
				}, 'config.yaml')
			];
			ruleFiles.forEach(function(f) {
				buttons.push(E('button', {
					'class': 'et-tab' + (activeFile === f.name ? ' active' : ''),
					'click': function() { selectFile(f.name); }
				}, f.name + ' (' + f.lines + ')'));
			});
			buttons.push(E('button', {
				'class': 'et-tab',
				'click': function() {
					newFileWrap.style.display = newFileWrap.style.display === 'none' ? '' : 'none';
				}
			}, '+ ' + _('New Rule File')));
			L.dom.content(tabsEl, buttons);
		}

		renderTabs();

		return E('div', { 'class': 'et-wb' }, [
			E('div', { 'class': 'et-bar' }, [
				E('div', { 'class': 'et-bar-group' }, [
					E('h2', { 'class': 'et-title' }, _('CatProxy L3 Split Routing')),
					E('span', { 'class': 'et-sub' }, _('Clash-compatible rules · nft_chnroute · SIGHUP hot reload'))
				]),
				E('div', { 'class': 'et-bar-group' }, [
					E('button', { 'class': 'btn cbi-button-action', 'click': function() { saveCurrent(true); } }, _('Save & Hot Reload')),
					E('button', { 'class': 'btn cbi-button', 'click': function() { saveCurrent(false); } }, _('Save Only'))
				])
			]),
			E('div', { 'class': 'et-explain-bar' }, [
				E('strong', { 'class': 'et-sub' }, 'explain'),
				explainInput,
				E('button', { 'class': 'btn cbi-button-action', 'click': runExplain }, _('Explain Route'))
			]),
			explainOut,
			bannerEl,
			tabsEl,
			newFileWrap,
			editorEl
		]);
	}
});
