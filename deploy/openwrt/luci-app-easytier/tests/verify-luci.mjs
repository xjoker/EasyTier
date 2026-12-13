#!/usr/bin/env node
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';

const repoRoot = path.resolve(import.meta.dirname, '../../../..');
const luciRoot = path.join(repoRoot, 'deploy/openwrt/luci-app-easytier/root');
const rpcdBin = path.join(luciRoot, 'usr/libexec/rpcd/luci.easytier');

function checkJson(relPath) {
	const full = path.join(luciRoot, relPath);
	return JSON.parse(fs.readFileSync(full, 'utf8'));
}

// 1. Static menu, ACL, and workbench-ui invariants
const menu = checkJson('usr/share/luci/menu.d/luci-app-easytier.json');
const acl = checkJson('usr/share/rpcd/acl.d/luci-app-easytier.json');

const viewRoutes = Object.entries(menu).filter(([, v]) => v.action && v.action.type === 'view');
assert.ok(viewRoutes.length > 0 && viewRoutes.length <= 4, `Expected 1..4 top-level views, got ${viewRoutes.length}`);

const aclMethods = new Set([
	...acl['luci-app-easytier'].read.ubus['luci.easytier'],
	...acl['luci-app-easytier'].write.ubus['luci.easytier']
]);

// 2. Shell syntax check on rpcd, init, and build-apk.sh
for (const shFile of [
	rpcdBin,
	path.join(repoRoot, 'deploy/openwrt/easytier.init'),
	path.join(repoRoot, 'deploy/openwrt/build-apk.sh')
]) {
	execFileSync('sh', ['-n', shFile], { stdio: 'inherit' });
}

// 3. Live rpcd list & contract parity check
const listOut = execFileSync(rpcdBin, ['list'], { encoding: 'utf8' });
const rpcdMethods = new Set(Object.keys(JSON.parse(listOut)));
for (const m of aclMethods) {
	assert.ok(rpcdMethods.has(m), `ACL method '${m}' missing from rpcd list`);
}
for (const m of rpcdMethods) {
	assert.ok(aclMethods.has(m), `rpcd method '${m}' missing from ACL`);
}

// 4. Live rpcd behavioral & security tests
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'et-luci-test-'));
try {
	const cfgDir = path.join(tmp, 'etc');
	const binDir = path.join(tmp, 'bin');
	fs.mkdirSync(cfgDir, { recursive: true, mode: 0o700 });
	fs.mkdirSync(binDir, { recursive: true });

	const mockCore = path.join(binDir, 'easytier-core');
	const mockCli = path.join(binDir, 'easytier-cli');
	const mockInit = path.join(binDir, 'init');

	fs.writeFileSync(mockCore, `#!/bin/sh
if [ "$1" = "--version" ]; then echo "easytier-core 20261213.9+deadbeef"; exit 0; fi
if [ "$1" = "--check-config" ]; then
  grep -q 'INVALID_SYNTAX' "$3" && { echo "syntax error" >&2; exit 1; }
  exit 0
fi
exit 0
`, { mode: 0o755 });

	fs.writeFileSync(mockCli, `#!/bin/sh
if [ "$1" = "cat-proxy" ] && [ "$2" = "explain" ]; then
  grep -q 'BROKEN_YAML' "$4" && { echo "bad yaml" >&2; exit 1; }
  echo "Input: $6"
  echo "Target Group: us-exit"
  exit 0
fi
if [ "$1" = "-o" ] && [ "$2" = "json" ] && [ "$3" = "peer" ]; then
  echo '[{"id":101,"hostname":"jp-ix","ipv4":"10.144.144.2","cost":"p2p","lat_ms":18.4,"loss_rate":0.0}]'
  exit 0
fi
echo '[]'
`, { mode: 0o755 });

	fs.writeFileSync(mockInit, `#!/bin/sh
echo "init:$1"
exit 0
`, { mode: 0o755 });

	const env = {
		...process.env,
		EASYTIER_CONFIG_DIR: cfgDir,
		EASYTIER_BIN_CORE: mockCore,
		EASYTIER_BIN_CLI: mockCli,
		EASYTIER_INIT_SCRIPT: mockInit
	};

	function callRpcd(method, payload = {}) {
		const res = spawnSync(rpcdBin, ['call', method], {
			input: JSON.stringify(payload),
			encoding: 'utf8',
			env
		});
		assert.equal(res.status, 0, `rpcd ${method} exited ${res.status}: ${res.stderr}`);
		return JSON.parse(res.stdout);
	}

	// Save valid config & verify 0600 + secret masking
	const sampleToml = 'hostname = "router"\nnetwork_secret = "super-secret-value"\npassword = "ss-password"\n';
	const saveOk = callRpcd('save_config', { content: sampleToml, restart: false });
	assert.equal(saveOk.ok, true);
	const mode = fs.statSync(path.join(cfgDir, 'easytier.toml')).mode & 0o777;
	assert.equal(mode, 0o600, `Expected 0600 mode, got ${mode.toString(8)}`);

	const masked = callRpcd('get_config', { reveal: false });
	assert.equal(masked.ok, true);
	assert.equal(masked.masked, true);
	assert.ok(!masked.content.includes('super-secret-value'), 'network_secret must be masked');
	assert.ok(!masked.content.includes('ss-password'), 'password must be masked');

	const revealed = callRpcd('get_config', { reveal: true });
	assert.equal(revealed.masked, false);
	assert.ok(revealed.content.includes('super-secret-value'));

	// Reject invalid config without clobbering existing valid file
	const saveBad = callRpcd('save_config', { content: 'INVALID_SYNTAX', restart: false });
	assert.equal(saveBad.ok, false);
	assert.ok(fs.readFileSync(path.join(cfgDir, 'easytier.toml'), 'utf8').includes('super-secret-value'));

	// Path traversal blocked on rule files
	assert.equal(callRpcd('save_rule_file', { name: '../evil.list', content: 'x' }).ok, false);
	assert.equal(callRpcd('save_rule_file', { name: 'a/b.list', content: 'x' }).ok, false);
	assert.equal(callRpcd('save_rule_file', { name: 'bad.sh', content: 'x' }).ok, false);
	assert.equal(callRpcd('save_rule_file', { name: '10-custom.list', content: 'DOMAIN,openai.com,us-exit' }).ok, true);

	// CatProxy save + explain + injection block
	assert.equal(callRpcd('save_catproxy', { content: 'enabled: true\n', reload: true }).ok, true);
	const explainOk = callRpcd('explain_target', { target: 'openai.com' });
	assert.equal(explainOk.ok, true);
	assert.ok(explainOk.output.includes('us-exit'));
	assert.equal(callRpcd('explain_target', { target: 'openai.com;id' }).ok, false);

	// Service action allowlist
	assert.equal(callRpcd('service_action', { action: 'reload' }).ok, true);
	assert.equal(callRpcd('service_action', { action: 'rm -rf /' }).ok, false);

	// Status & peers
	const st = callRpcd('status');
	assert.equal(st.ok, true);
	assert.ok(st.core_version.includes('20261213.9'));
	const peers = callRpcd('peers');
	assert.equal(peers.ok, true);
	assert.equal(peers.data[0].hostname, 'jp-ix');
} finally {
	fs.rmSync(tmp, { recursive: true, force: true });
}

// 5. JS syntax, zero inline #hex, and mock-LuCI view render smoke test
const jsFiles = [
	'www/luci-static/resources/easytier/api.js',
	'www/luci-static/resources/view/easytier/overview.js',
	'www/luci-static/resources/view/easytier/catproxy.js',
	'www/luci-static/resources/view/easytier/mesh.js',
	'www/luci-static/resources/view/easytier/logs.js'
];

function makeEl(tag, attrs = {}, children = []) {
	const el = {
		tagName: tag.toUpperCase(),
		attributes: { ...attrs },
		children: [],
		style: {},
		className: attrs.class || '',
		value: typeof children === 'string' ? children : '',
		textContent: typeof children === 'string' ? children : '',
		listeners: {},
		addEventListener(k, fn) { this.listeners[k] = fn; }
	};
	if (Array.isArray(children)) el.children = children;
	return el;
}

const declaredRpcMethods = [];
function loadLuciModule(relPath, extraGlobals = {}) {
	const src = fs.readFileSync(path.join(luciRoot, relPath), 'utf8');
	assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(src), `Hardcoded hex color literal found in ${relPath}`);
	const stripped = src.replace(/^'require [^']+';\s*$/gm, '');
	const sandbox = {
		String, Number, Boolean, Array, Object, Promise, JSON, URL, URLSearchParams,
		console,
		_: (s) => {
			const str = new String(s);
			str.format = (...args) => s.replace(/%s/g, () => String(args.shift() ?? ''));
			return str;
		},
		E: makeEl,
		L: {
			resource: (p) => '/luci-static/resources/' + p,
			dom: { content: (node, content) => { node.children = Array.isArray(content) ? content : (content ? [content] : []); } }
		},
		baseclass: { extend: (obj) => obj },
		view: { extend: (obj) => obj },
		poll: { add: () => {} },
		ui: { addNotification: () => {} },
		rpc: {
			declare: (spec) => {
				declaredRpcMethods.push(spec.method);
				return () => Promise.resolve({ ok: true, data: [], files: [], output: '' });
			}
		},
		...extraGlobals
	};
	const fn = vm.runInNewContext(`(function(){\n${stripped}\n})`, sandbox, { filename: relPath });
	return fn();
}

const apiMod = loadLuciModule(jsFiles[0]);
for (const m of declaredRpcMethods) {
	assert.ok(rpcdMethods.has(m), `api.js declares unknown rpcd method '${m}'`);
}

for (const viewPath of jsFiles.slice(1)) {
	const viewMod = loadLuciModule(viewPath, { api: apiMod });
	const loaded = await viewMod.load();
	const dom = viewMod.render(loaded);
	assert.equal(dom.tagName, 'DIV', `${viewPath} must render a root workbench DIV`);
	assert.equal(dom.className, 'et-wb', `${viewPath} root class must be et-wb`);
}

console.log('ALL LUCI & RPCD VERIFICATION CHECKS PASSED');
