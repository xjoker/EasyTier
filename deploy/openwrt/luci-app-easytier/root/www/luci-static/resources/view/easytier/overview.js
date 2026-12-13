'use strict';
'require view';
'require poll';
'require ui';
'require easytier.api as api';

function peerIdOf(p) {
	return String(p.id || p.peer_id || p.ipv4 || p.hostname || '');
}

function getSelectedPeerFromUrl() {
	try {
		return new URLSearchParams(window.location.search).get('peer') || '';
	} catch (e) {
		return '';
	}
}

function setSelectedPeerInUrl(id) {
	try {
		var url = new URL(window.location.href);
		if (id) url.searchParams.set('peer', id);
		else url.searchParams.delete('peer');
		window.history.pushState({ peer: id || '' }, '', url.toString());
	} catch (e) {}
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		api.ensureCss();
		return Promise.all([
			api.calls.status(),
			api.calls.peers(),
			api.calls.linkStats(),
			api.calls.linkEvents()
		]);
	},

	render: function(initial) {
		var self = this;
		var state = {
			status: initial[0] || {},
			peers: api.unwrapList(initial[1]),
			linkStats: api.unwrapList(initial[2]),
			linkEvents: api.unwrapList(initial[3]),
			updateInfo: null,
			selectedPeer: getSelectedPeerFromUrl()
		};

		var bannerEl = E('div', { 'class': 'et-banner', 'style': 'display:none' });
		var statusPill = E('span', { 'class': 'et-pill' }, _('Checking...'));
		var metaEl = E('span', { 'class': 'et-sub et-mono' });
		var kpiEl = E('div', { 'class': 'et-kpi-row' });
		var peersBody = E('tbody');
		var eventsBody = E('tbody');
		var updateBox = E('div', { 'class': 'et-bar-group' });
		var drawerHost = E('div');

		function runService(action) {
			api.setBanner(bannerEl, '', _('Running service %s...').format(action));
			api.calls.serviceAction(action).then(function(res) {
				if (res && res.ok) {
					api.setBanner(bannerEl, 'ok', _('Service %s succeeded.').format(action));
				} else {
					api.setBanner(bannerEl, 'err', (res && res.error) || _('Service action failed.'));
				}
				return refresh();
			}).catch(function(err) {
				api.setBanner(bannerEl, 'err', String(err));
			});
		}

		function doCheckUpdate() {
			api.setBanner(bannerEl, '', _('Checking GitHub releases...'));
			api.calls.checkUpdate('xjoker/EasyTier').then(function(res) {
				if (!res || !res.ok) {
					api.setBanner(bannerEl, 'err', (res && res.error) || _('Failed to check updates.'));
					return;
				}
				state.updateInfo = res;
				renderUpdateControls();
				if (res.update_available) {
					api.setBanner(bannerEl, 'warn', _('New release %s available (arch: %s).').format(res.latest_tag, res.arch));
				} else {
					api.setBanner(bannerEl, 'ok', _('Already up to date (%s).').format(res.latest_tag));
				}
			}).catch(function(err) {
				api.setBanner(bannerEl, 'err', String(err));
			});
		}

		function doApplyUpdate(mode) {
			var tag = (state.updateInfo && state.updateInfo.latest_tag) || 'latest';
			api.setBanner(bannerEl, 'warn', _('Downloading & verifying %s (%s)...').format(mode, tag));
			api.calls.applyUpdate(mode, tag, 'xjoker/EasyTier').then(function(res) {
				if (!res || !res.ok) {
					api.setBanner(bannerEl, 'err', (res && res.error) || _('Update failed.'));
					return;
				}
				api.setBanner(bannerEl, 'ok', _('Update (%s) installed. Refreshing page...').format(mode));
				if (mode === 'frontend' || mode === 'bundle') {
					window.setTimeout(function() { window.location.reload(); }, 1500);
				} else {
					refresh();
				}
			}).catch(function(err) {
				api.setBanner(bannerEl, 'err', String(err));
			});
		}

		function renderUpdateControls() {
			var nodes = [
				E('button', {
					'class': 'btn cbi-button',
					'click': doCheckUpdate
				}, _('Check GitHub Update'))
			];
			if (state.updateInfo && state.updateInfo.ok) {
				nodes.push(E('button', {
					'class': 'btn cbi-button-action',
					'click': function() { doApplyUpdate('bundle'); }
				}, _('Update All (.apk)')));
				nodes.push(E('button', {
					'class': 'btn cbi-button',
					'click': function() { doApplyUpdate('frontend'); }
				}, _('Update UI Only (.apk)')));
				nodes.push(E('button', {
					'class': 'btn cbi-button',
					'click': function() { doApplyUpdate('binary'); }
				}, _('Update Binaries')));
			}
			L.dom.content(updateBox, nodes);
		}

		function findLinkStat(peer) {
			var pid = String(peer.id || peer.peer_id || '');
			for (var i = 0; i < state.linkStats.length; i++) {
				var s = state.linkStats[i];
				if (String(s.peer_id || s.id || '') === pid)
					return s;
			}
			return null;
		}

		function closeDrawer(pushUrl) {
			state.selectedPeer = '';
			if (pushUrl) setSelectedPeerInUrl('');
			L.dom.content(drawerHost, null);
		}

		function renderDrawer() {
			if (!state.selectedPeer) {
				L.dom.content(drawerHost, null);
				return;
			}
			var peer = null;
			for (var i = 0; i < state.peers.length; i++) {
				if (peerIdOf(state.peers[i]) === state.selectedPeer) {
					peer = state.peers[i];
					break;
				}
			}
			if (!peer) {
				L.dom.content(drawerHost, null);
				return;
			}
			var stat = findLinkStat(peer);
			var peerEvents = state.linkEvents.filter(function(ev) {
				return String(ev.peer_id || '') === String(peer.id || peer.peer_id || '');
			}).slice(0, 10);

			var kvPairs = [
				[ _('Hostname'), peer.hostname || '-' ],
				[ _('Peer ID'), String(peer.id || peer.peer_id || '-') ],
				[ _('Virtual IPv4'), peer.ipv4 || '-' ],
				[ _('Link Type'), peer.cost || peer.tunnel_proto || '-' ],
				[ _('Latency'), api.formatLatency(peer.lat_ms || (stat && stat.rtt_ms)) ],
				[ _('Packet Loss'), api.formatLoss(peer.loss_rate !== undefined ? peer.loss_rate : (stat && stat.loss_rate)) ],
				[ _('Est. Bandwidth'), stat ? api.formatMbps(stat.est_bw_bps || stat.bw_bps) : '-' ],
				[ _('NAT Type'), peer.nat_type || '-' ],
				[ _('Version'), peer.version || '-' ]
			];

			var dl = E('dl', { 'class': 'et-kv' }, kvPairs.reduce(function(acc, pair) {
				acc.push(E('dt', {}, pair[0]));
				acc.push(E('dd', {}, pair[1]));
				return acc;
			}, []));

			var drawer = E('div', {
				'class': 'et-drawer-backdrop',
				'click': function(ev) {
					if (ev.target === ev.currentTarget) closeDrawer(true);
				}
			}, [
				E('div', { 'class': 'et-drawer' }, [
					E('div', { 'class': 'et-bar' }, [
						E('h3', { 'class': 'et-title' }, peer.hostname || state.selectedPeer),
						E('button', {
							'class': 'btn cbi-button',
							'click': function() { closeDrawer(true); }
						}, _('Close'))
					]),
					dl,
					E('div', { 'class': 'et-section-head' }, [ E('h3', {}, _('Recent Peer Events')) ]),
					E('pre', { 'class': 'et-pre' },
						peerEvents.length ? JSON.stringify(peerEvents, null, 2) : _('No recent link events for this peer.'))
				])
			]);
			L.dom.content(drawerHost, drawer);
		}

		function renderAll() {
			var st = state.status || {};
			statusPill.className = 'et-pill ' + (st.running ? 'ok' : 'err');
			statusPill.textContent = st.running ? _('Running') : _('Stopped');
			metaEl.textContent = [
				st.core_version || _('core not installed'),
				st.ui_package ? ('UI ' + st.ui_package) : '',
				st.arch ? ('arch ' + st.arch) : '',
				st.running ? ('PID ' + st.pid + ' · ' + api.formatRss(st.rss_kb)) : ''
			].filter(Boolean).join('  |  ');

			var directCount = 0;
			var relayCount = 0;
			state.peers.forEach(function(p) {
				var cost = String(p.cost || '').toLowerCase();
				if (cost === 'p2p' || cost === 'local' || cost === '1') directCount++;
				else relayCount++;
			});

			L.dom.content(kpiEl, [
				E('div', { 'class': 'et-kpi' }, [
					E('div', { 'class': 'et-kpi-label' }, _('Peers Online')),
					E('div', { 'class': 'et-kpi-val' }, String(state.peers.length))
				]),
				E('div', { 'class': 'et-kpi' }, [
					E('div', { 'class': 'et-kpi-label' }, _('Direct / Relay')),
					E('div', { 'class': 'et-kpi-val' }, directCount + ' / ' + relayCount)
				]),
				E('div', { 'class': 'et-kpi' }, [
					E('div', { 'class': 'et-kpi-label' }, _('CatProxy L3')),
					E('div', { 'class': 'et-kpi-val' }, st.catproxy_exists ? _('Configured') : _('Not Set'))
				]),
				E('div', { 'class': 'et-kpi' }, [
					E('div', { 'class': 'et-kpi-label' }, _('Memory RSS')),
					E('div', { 'class': 'et-kpi-val' }, api.formatRss(st.rss_kb))
				])
			]);

			if (!state.peers.length) {
				L.dom.content(peersBody, E('tr', {}, [
					E('td', { 'colspan': '8', 'class': 'et-sub' },
						st.running ? _('No peers connected yet.') : _('Start easytier-core to inspect live peers.'))
				]));
			} else {
				L.dom.content(peersBody, state.peers.map(function(p) {
					var stat = findLinkStat(p);
					var pid = peerIdOf(p);
					return E('tr', {
						'class': 'et-clickable',
						'click': function() {
							state.selectedPeer = pid;
							setSelectedPeerInUrl(pid);
							renderDrawer();
						}
					}, [
						E('td', { 'class': 'et-mono' }, p.hostname || '-'),
						E('td', { 'class': 'et-mono' }, p.ipv4 || '-'),
						E('td', {}, p.cost || '-'),
						E('td', { 'class': 'et-mono' }, p.tunnel_proto || '-'),
						E('td', {}, api.formatLatency(p.lat_ms || (stat && stat.rtt_ms))),
						E('td', {}, api.formatLoss(p.loss_rate !== undefined ? p.loss_rate : (stat && stat.loss_rate))),
						E('td', {}, stat ? api.formatMbps(stat.est_bw_bps || stat.bw_bps) : '-'),
						E('td', {}, p.nat_type || '-')
					]);
				}));
			}

			if (!state.linkEvents.length) {
				L.dom.content(eventsBody, E('tr', {}, [
					E('td', { 'colspan': '4', 'class': 'et-sub' }, _('No recent link monitor events.'))
				]));
			} else {
				L.dom.content(eventsBody, state.linkEvents.slice(0, 20).map(function(ev) {
					return E('tr', {}, [
						E('td', { 'class': 'et-mono' }, String(ev.timestamp || ev.time || '-')),
						E('td', { 'class': 'et-mono' }, String(ev.peer_id || '-')),
						E('td', {}, String(ev.kind || ev.event || '-')),
						E('td', { 'class': 'et-mono' }, String(ev.reason || ev.detail || '-'))
					]);
				}));
			}

			renderDrawer();
		}

		function refresh() {
			return Promise.all([
				api.calls.status(),
				api.calls.peers(),
				api.calls.linkStats(),
				api.calls.linkEvents()
			]).then(function(res) {
				state.status = res[0] || {};
				state.peers = api.unwrapList(res[1]);
				state.linkStats = api.unwrapList(res[2]);
				state.linkEvents = api.unwrapList(res[3]);
				renderAll();
			});
		}

		if (typeof window !== 'undefined') {
			window.addEventListener('popstate', function() {
				state.selectedPeer = getSelectedPeerFromUrl();
				renderDrawer();
			});
			window.addEventListener('keydown', function(ev) {
				if (ev.key === 'Escape' && state.selectedPeer) closeDrawer(true);
			});
		}

		renderUpdateControls();
		renderAll();
		poll.add(refresh, 5);

		return E('div', { 'class': 'et-wb' }, [
			E('div', { 'class': 'et-bar' }, [
				E('div', { 'class': 'et-bar-group' }, [
					E('h2', { 'class': 'et-title' }, 'EasyTier'),
					statusPill,
					metaEl
				]),
				E('div', { 'class': 'et-bar-group' }, [
					E('button', { 'class': 'btn cbi-button-action', 'click': function() { runService('restart'); } }, _('Restart')),
					E('button', { 'class': 'btn cbi-button', 'click': function() { runService('reload'); } }, _('Hot Reload')),
					E('button', { 'class': 'btn cbi-button', 'click': function() { runService('stop'); } }, _('Stop')),
					E('button', { 'class': 'btn cbi-button', 'click': function() { runService('start'); } }, _('Start'))
				])
			]),
			E('div', { 'class': 'et-bar' }, [
				E('span', { 'class': 'et-sub' }, _('GitHub Release Updater (OpenWrt 25 APK + Binaries)')),
				updateBox
			]),
			bannerEl,
			kpiEl,
			E('div', { 'class': 'et-section-head' }, [
				E('h3', {}, _('Peers & Link Quality')),
				E('span', { 'class': 'et-sub' }, _('Click any peer row for details'))
			]),
			E('div', { 'class': 'et-table-wrap' }, [
				E('table', { 'class': 'et-table' }, [
					E('thead', {}, [
						E('tr', {}, [
							E('th', {}, _('Hostname')),
							E('th', {}, _('Virtual IP')),
							E('th', {}, _('Path')),
							E('th', {}, _('Proto')),
							E('th', {}, _('RTT')),
							E('th', {}, _('Loss')),
							E('th', {}, _('Est. BW')),
							E('th', {}, _('NAT'))
						])
					]),
					peersBody
				])
			]),
			E('div', { 'class': 'et-section-head' }, [
				E('h3', {}, _('Link Monitor Events'))
			]),
			E('div', { 'class': 'et-table-wrap' }, [
				E('table', { 'class': 'et-table' }, [
					E('thead', {}, [
						E('tr', {}, [
							E('th', {}, _('Time')),
							E('th', {}, _('Peer')),
							E('th', {}, _('Event')),
							E('th', {}, _('Detail'))
						])
					]),
					eventsBody
				])
			]),
			drawerHost
		]);
	}
});
