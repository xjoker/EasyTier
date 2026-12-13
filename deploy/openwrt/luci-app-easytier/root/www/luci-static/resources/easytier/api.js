'use strict';
'require baseclass';
'require rpc';

var cssLoaded = false;

var calls = {
	status: rpc.declare({ object: 'luci.easytier', method: 'status' }),
	peers: rpc.declare({ object: 'luci.easytier', method: 'peers' }),
	routes: rpc.declare({ object: 'luci.easytier', method: 'routes' }),
	linkStats: rpc.declare({ object: 'luci.easytier', method: 'link_stats' }),
	linkEvents: rpc.declare({ object: 'luci.easytier', method: 'link_events' }),
	vpnPortal: rpc.declare({ object: 'luci.easytier', method: 'vpn_portal' }),
	serviceAction: rpc.declare({
		object: 'luci.easytier',
		method: 'service_action',
		params: [ 'action' ]
	}),
	getConfig: rpc.declare({
		object: 'luci.easytier',
		method: 'get_config',
		params: [ 'reveal' ]
	}),
	saveConfig: rpc.declare({
		object: 'luci.easytier',
		method: 'save_config',
		params: [ 'content', 'restart' ]
	}),
	getCatProxy: rpc.declare({ object: 'luci.easytier', method: 'get_catproxy' }),
	saveCatProxy: rpc.declare({
		object: 'luci.easytier',
		method: 'save_catproxy',
		params: [ 'content', 'reload' ]
	}),
	listRuleFiles: rpc.declare({ object: 'luci.easytier', method: 'list_rule_files' }),
	getRuleFile: rpc.declare({
		object: 'luci.easytier',
		method: 'get_rule_file',
		params: [ 'name' ]
	}),
	saveRuleFile: rpc.declare({
		object: 'luci.easytier',
		method: 'save_rule_file',
		params: [ 'name', 'content', 'reload' ]
	}),
	explainTarget: rpc.declare({
		object: 'luci.easytier',
		method: 'explain_target',
		params: [ 'target' ]
	}),
	logs: rpc.declare({
		object: 'luci.easytier',
		method: 'logs',
		params: [ 'lines' ]
	}),
	checkUpdate: rpc.declare({
		object: 'luci.easytier',
		method: 'check_update',
		params: [ 'repo' ]
	}),
	applyUpdate: rpc.declare({
		object: 'luci.easytier',
		method: 'apply_update',
		params: [ 'mode', 'version', 'repo' ]
	}),
	securityAudit: rpc.declare({ object: 'luci.easytier', method: 'security_audit' })
};

return baseclass.extend({
	calls: calls,

	ensureCss: function() {
		if (cssLoaded || typeof document === 'undefined')
			return;
		cssLoaded = true;
		var href = (typeof L !== 'undefined' && L.resource)
			? L.resource('easytier/workbench.css')
			: '/luci-static/resources/easytier/workbench.css';
		var link = document.createElement('link');
		link.rel = 'stylesheet';
		link.href = href;
		document.head.appendChild(link);
	},

	formatRss: function(kb) {
		var n = Number(kb || 0);
		if (!n) return '0 MB';
		return (n / 1024).toFixed(1) + ' MB';
	},

	formatMbps: function(bps) {
		var n = Number(bps || 0);
		if (!n || isNaN(n)) return '-';
		var mbps = (n * 8) / 1000000;
		if (mbps >= 100) return mbps.toFixed(0) + ' Mbps';
		if (mbps >= 1) return mbps.toFixed(1) + ' Mbps';
		return ((n * 8) / 1000).toFixed(0) + ' Kbps';
	},

	formatLatency: function(val) {
		if (val === null || val === undefined || val === '') return '-';
		var n = Number(val);
		if (isNaN(n)) return String(val);
		return n.toFixed(1) + ' ms';
	},

	formatLoss: function(val) {
		if (val === null || val === undefined || val === '') return '-';
		var n = Number(val);
		if (isNaN(n)) return String(val);
		var pct = n <= 1 ? n * 100 : n;
		return pct.toFixed(2) + '%';
	},

	unwrapList: function(resp) {
		if (!resp || !resp.ok || !resp.data) return [];
		if (Array.isArray(resp.data)) return resp.data;
		if (Array.isArray(resp.data.peers)) return resp.data.peers;
		if (Array.isArray(resp.data.routes)) return resp.data.routes;
		if (Array.isArray(resp.data.links)) return resp.data.links;
		if (Array.isArray(resp.data.events)) return resp.data.events;
		return [];
	},

	setBanner: function(el, kind, text) {
		if (!el) return;
		el.className = 'et-banner ' + (kind || '');
		el.style.display = text ? '' : 'none';
		el.textContent = text || '';
	}
});
