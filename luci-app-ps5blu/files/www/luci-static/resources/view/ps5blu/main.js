'use strict';

'require view';
'require rpc';
'require uci';
'require ui';
'require poll';
'require request';

const CONFIG = 'ps5blu';
const SECTION = 'main';
const PAYLOAD_DIR = '/etc/ps5-blu-point/payloads';
const PROJECT_URL = 'https://github.com/ssfly33/openwrt-ps5blu';
const PLUGIN_RELEASES_URL = PROJECT_URL + '/releases';
const PS5BLU_URL = 'https://github.com/Gl0ttis/ps5-blu-point';
const ELFLDR_URL = 'https://github.com/ps5-payload-dev/elfldr';
const PLDMGR_URL = 'https://github.com/itsPLK/ps5-payload-manager';
const PLDMGR_VERSION = '0.6.7';

const callStatus = rpc.declare({
	object: 'luci.ps5blu',
	method: 'status',
	reject: true
});

const callStart = rpc.declare({
	object: 'luci.ps5blu',
	method: 'start',
	reject: true
});

const callStop = rpc.declare({
	object: 'luci.ps5blu',
	method: 'stop',
	reject: true
});

const callPayloads = rpc.declare({
	object: 'luci.ps5blu',
	method: 'payloads',
	reject: true
});

const callFirmwares = rpc.declare({
	object: 'luci.ps5blu',
	method: 'firmwares',
	reject: true
});

const callInterfaces = rpc.declare({
	object: 'luci.ps5blu',
	method: 'interfaces',
	reject: true
});

const callDeletePayload = rpc.declare({
	object: 'luci.ps5blu',
	method: 'delete_payload',
	params: ['name'],
	reject: true
});

const callPayloadNow = rpc.declare({
	object: 'luci.ps5blu',
	method: 'payload_now',
	reject: true
});

const callPldmgrUpdate = rpc.declare({
	object: 'luci.ps5blu',
	method: 'pldmgr_update',
	params: ['force'],
	reject: true
});

const callUpstreamUpdate = rpc.declare({
	object: 'luci.ps5blu',
	method: 'upstream_update',
	params: ['force'],
	reject: true
});

const callPluginUpdate = rpc.declare({
	object: 'luci.ps5blu',
	method: 'plugin_update',
	params: ['force'],
	reject: true
});

const callColdBootAck = rpc.declare({
	object: 'luci.ps5blu',
	method: 'cold_boot_ack',
	reject: true
});

const callPreflight = rpc.declare({
	object: 'luci.ps5blu',
	method: 'preflight',
	reject: true
});

const callDiagnostics = rpc.declare({
	object: 'luci.ps5blu',
	method: 'diagnostics',
	reject: true
});

const callSave = rpc.declare({
	object: 'luci.ps5blu',
	method: 'save',
	params: [
		'iface', 'firmware', 'target_ip', 'target_mac', 'timeout',
		'payload_wait', 'payload_delay', 'payload_start_delay', 'payload_min_total', 'pause_odhcpd',
		'standby', 'ddp_gate', 'verbose', 'payloads'
	],
	reject: true
});

function errorMessage(err) {
	if (!err)
		return '未知错误';
	if (typeof err === 'string')
		return err;
	if (err.message)
		return String(err.message);
	if (err.error)
		return String(err.error);
	try {
		return JSON.stringify(err);
	} catch (e) {
		return String(err);
	}
}

function shortCommit(value) {
	return String(value || '').slice(0, 7);
}

function isInteger(value) {
	return typeof value === 'number' && isFinite(value) && Math.floor(value) === value;
}

function inRange(value, min, max) {
	return isInteger(value) && value >= min && value <= max;
}

function parseUciInt(value, fallback) {
	if (value === undefined || value === null)
		return fallback;
	const text = String(value).trim();
	if (text === '')
		return fallback;
	const n = Number(text);
	return isInteger(n) ? n : fallback;
}

function toBool(value, fallback) {
	if (value === undefined || value === null)
		return fallback;
	if (typeof value === 'boolean')
		return value;
	const text = String(value).toLowerCase();
	return text === '1' || text === 'true' || text === 'yes' ||
		text === 'on' || text === 'enabled';
}

function validIPv4(value) {
	const parts = String(value).split('.');
	if (parts.length !== 4)
		return false;
	for (let i = 0; i < 4; i++) {
		const part = parts[i];
		if (!/^[0-9]{1,3}$/.test(part))
			return false;
		if (part.length > 1 && part.charAt(0) === '0')
			return false;
		if (Number(part) > 255)
			return false;
	}
	return true;
}

function validMAC(value) {
	return /^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$/.test(String(value));
}

function sanitizePayloadName(name) {
	let base = String(name || '').replace(/^.*[\\/]/, '');
	base = base.replace(/[^A-Za-z0-9._-]/g, '_');
	base = base.replace(/^[^A-Za-z0-9]+/, '');
	base = base.replace(/\.elf$/i, '');
	if (base === '')
		base = 'payload';
	if (base.length > 76)
		base = base.slice(0, 76);
	return base + '.elf';
}

function formatSize(size) {
	const n = Number(size) || 0;
	if (n < 1024)
		return n + ' B';
	if (n < 1024 * 1024)
		return (n / 1024).toFixed(1) + ' KB';
	return (n / 1024 / 1024).toFixed(1) + ' MB';
}

function delay(ms) {
	return new Promise(function(resolve) {
		window.setTimeout(resolve, ms);
	});
}

function readConfigFromUci() {
	const values = uci.get(CONFIG, SECTION) || {};
	return {
		iface: values.iface || 'br-lan',
		firmware: values.firmware || '13.20',
		target_ip: values.target_ip || '',
		target_mac: values.target_mac || '',
		timeout: parseUciInt(values.timeout, 900),
		payload_wait: parseUciInt(values.payload_wait, 45),
		payload_delay: parseUciInt(values.payload_delay, 2),
		payload_start_delay: parseUciInt(values.payload_start_delay, 20),
			payload_min_total: parseUciInt(values.payload_min_total, 15),
		pause_odhcpd: toBool(values.pause_odhcpd, true),
		standby: toBool(values.standby, true),
		ddp_gate: toBool(values.ddp_gate, false),
		verbose: toBool(values.verbose, false)
	};
}

function buildPayloadState(payloadData) {
	const files = (payloadData && Array.isArray(payloadData.files)) ? payloadData.files : [];
	const configured = (payloadData && Array.isArray(payloadData.configured)) ? payloadData.configured : [];
	const fileMap = {};
	const result = [];
	const seen = {};

	files.forEach(function(file) {
		if (file && typeof file.name === 'string')
			fileMap[file.name] = file;
	});

	configured.forEach(function(name) {
		if (typeof name !== 'string' || seen[name])
			return;
		seen[name] = true;
		const file = fileMap[name];
		result.push({
			name: name,
			size: file ? (file.size || 0) : 0,
			exists: !!file,
			checked: true
		});
	});

	files.filter(function(file) {
		return file && typeof file.name === 'string' && !seen[file.name];
	}).sort(function(a, b) {
		return String(a.name).localeCompare(String(b.name));
	}).forEach(function(file) {
		seen[file.name] = true;
		result.push({
			name: file.name,
			size: file.size || 0,
			exists: true,
			checked: false
		});
	});

	return result;
}

return view.extend({
	load: function() {
		return uci.load(CONFIG).then(function() {
			return Promise.all([
				callStatus(),
				callPayloads(),
				callFirmwares(),
				callInterfaces()
			]);
		}).then(function(results) {
			const firmwareResult = results[2] || {};
			const interfaceResult = results[3] || {};

			return {
				status: results[0] || {},
				payloads: results[1] || {},
				firmwares: Array.isArray(firmwareResult.firmwares) ? firmwareResult.firmwares : [],
				interfaces: Array.isArray(interfaceResult.interfaces) ? interfaceResult.interfaces : [],
				config: readConfigFromUci()
			};
		}).catch(function(err) {
			return { error: errorMessage(err) };
		});
	},

	render: function(data) {
		if (data.error) {
			return E('div', { class: 'cbi-map' }, [
				E('h2', {}, 'PS5 Blu-Point'),
				E('div', { class: 'alert-message error' }, '加载失败：' + data.error)
			]);
		}

		const interfaces = Array.isArray(data.interfaces) ? data.interfaces : [];
		const firmwares = Array.isArray(data.firmwares) ? data.firmwares : [];
		const initialStatus = data.status || {};
		let config = data.config || readConfigFromUci();
		let payloadState = buildPayloadState(data.payloads || {});

		let running = false;
		let enabled = false;
		let operationBusy = false;
		let optimisticRunning = null;
		let payloadRenderLock = null;

		let switchInput = null;
		let statusBadge = null;
		let statusMessage = null;
		let statusTarget = null;
		let statusDetail = null;
		let statusPayloadResults = null;
		let statusAutoDisable = null;
		let enabledWarning = null;
		let statusUpdated = null;
		let logEl = null;
		let saveButton = null;
		let uploadButton = null;
		let fileInput = null;
		let payloadListEl = null;
		let uploadStatus = null;
		let lockNote = null;
		let ifaceSelect = null;
		let firmwareSelect = null;
		let targetIpInput = null;
		let targetMacInput = null;
		let timeoutInput = null;
		let payloadWaitInput = null;
		let payloadDelayInput = null;
		let payloadStartDelayInput = null;
		let payloadMinTotalInput = null;
		let payloadNowButton = null;
		let coldBootButton = null;
		let coldBootBusy = false;
		let preflightButton = null;
		let preflightResultEl = null;
		let preflightBusy = false;
		let diagnosticsButton = null;
		let diagnosticsResultEl = null;
		let diagnosticsBusy = false;
		let pldmgrUpdateText = null;
		let pldmgrUpdateButton = null;
		let pldmgrUpdateLink = null;
		let pldmgrUpdateBusy = false;
		let upstreamUpdateText = null;
		let upstreamUpdateButton = null;
		let upstreamUpdateLink = null;
		let upstreamUpdateBusy = false;
		let pluginUpdateText = null;
		let pluginUpdateButton = null;
		let pluginUpdateLink = null;
		let pluginUpdateBusy = false;
		let pauseOdhcpdInput = null;
		let standbyInput = null;
		let ddpGateInput = null;
		let verboseInput = null;
		const configControls = [];

		function isLocked() {
			return running || operationBusy;
		}

		function selectedPayloadNames() {
			return payloadState.filter(function(entry) {
				return entry.checked;
			}).map(function(entry) {
				return entry.name;
			});
		}

		function notify(text, type) {
			ui.addNotification(null, E('p', String(text)), type || 'info');
		}

		function validateForSave() {
			config.target_ip = String(config.target_ip || '').trim();
			config.target_mac = String(config.target_mac || '').trim();

			if (config.target_ip !== '' && !validIPv4(config.target_ip)) {
				notify('目标 IP 格式无效，请输入 IPv4 地址。', 'error');
				return false;
			}

			if (config.target_mac !== '' && !validMAC(config.target_mac)) {
				notify('目标 MAC 格式无效，例如 AA:BB:CC:DD:EE:FF。', 'error');
				return false;
			}

			if (!inRange(config.timeout, 30, 86400)) {
				notify('超时时间必须是 30–86400 之间的整数。', 'error');
				return false;
			}

			if (!inRange(config.payload_wait, 1, 600)) {
				notify('elfldr 等待时间必须是 1–600 之间的整数。', 'error');
				return false;
			}

			if (!inRange(config.payload_delay, 0, 100)) {
				notify('负载间隔必须是 0–100 之间的整数。', 'error');
				return false;
			}

			if (!inRange(config.payload_start_delay, 0, 600)) {
				notify('负载启动前等待必须是 0–600 之间的整数。', 'error');
				return false;
			}

			if (!inRange(config.payload_min_total, 0, 600)) {
				notify('最短累计启动时间必须是 0–600 之间的整数。', 'error');
				return false;
			}

			const missing = payloadState.filter(function(entry) {
				return entry.checked && !entry.exists;
			});

			if (missing.length > 0) {
				notify('负载文件不存在：' + missing[0].name + '。请取消勾选或删除该项。', 'error');
				return false;
			}

			return true;
		}

		function validateForStart() {
			if (!validateForSave())
				return false;

			if (config.target_ip === '' && config.target_mac === '') {
				notify('请至少填写目标 PS5 的 IP 或 MAC。', 'error');
				return false;
			}

			return true;
		}

		function saveConfig() {
			return callSave(
				config.iface,
				config.firmware,
				config.target_ip || '',
				config.target_mac || '',
				String(config.timeout),
				String(config.payload_wait),
				String(config.payload_delay),
				String(config.payload_start_delay),
				String(config.payload_min_total),
				config.pause_odhcpd ? '1' : '0',
				config.standby ? '1' : '0',
				config.ddp_gate ? '1' : '0',
				config.verbose ? '1' : '0',
				selectedPayloadNames()
			).then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : '保存失败');
				return true;
			});
		}

		function updateControls() {
			const locked = isLocked();

			switchInput.disabled = operationBusy;
			switchInput.checked = optimisticRunning !== null ? optimisticRunning : running;

			configControls.forEach(function(control) {
				control.disabled = locked;
			});

			saveButton.disabled = locked;
			uploadButton.disabled = locked;

			lockNote.style.display = locked ? '' : 'none';
			lockNote.textContent = running
				? '注入运行中，配置已锁定。请先关闭开关再修改。'
				: '操作进行中，请稍候…';

			if (payloadNowButton)
				payloadNowButton.disabled = operationBusy;

			if (payloadRenderLock !== locked)
				renderPayloads();
		}

		function renderPayloads() {
			const locked = isLocked();

			payloadListEl.textContent = '';

			if (payloadState.length === 0) {
				payloadListEl.appendChild(E('div', {
					class: 'cbi-value-description'
				}, '暂无负载文件。请上传 ELF。'));
			} else {
				payloadState.forEach(function(entry) {
					const checkbox = E('input', {
						type: 'checkbox',
						class: 'cbi-input-checkbox',
						change: function(ev) {
							entry.checked = ev.target.checked;
						}
					});
					checkbox.checked = !!entry.checked;
					checkbox.disabled = locked;

					const removeButton = E('button', {
						type: 'button',
						class: 'btn cbi-button cbi-button-remove',
						style: 'padding:2px 8px;font-size:90%',
						click: function(ev) {
							ev.preventDefault();
							onDeletePayload(entry.name);
						}
					}, '删除');
					removeButton.disabled = locked;

					const sizeEl = E('span', {
						style: 'color:' + (entry.exists ? '#6b7280' : '#c62828') +
							';font-size:90%;white-space:nowrap'
					}, entry.exists ? formatSize(entry.size) : '文件缺失');

					const row = E('div', {
						style: 'display:flex;align-items:center;gap:10px;padding:5px 0;' +
							'border-bottom:1px solid rgba(127,127,127,0.15)'
					}, [
						E('label', {
							style: 'flex:1;cursor:pointer;display:flex;align-items:center;gap:6px;min-width:0'
						}, [
							checkbox,
							E('span', { style: 'word-break:break-all' }, entry.name)
						]),
						sizeEl,
						removeButton
					]);

					payloadListEl.appendChild(row);
				});
			}

			payloadRenderLock = locked;
		}

		function onDeletePayload(name) {
			if (isLocked())
				return;

			if (!window.confirm('确定删除负载 "' + name + '"？'))
				return;

			operationBusy = true;
			optimisticRunning = null;
			updateControls();

			callDeletePayload(name).then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : '删除失败');

				payloadState = payloadState.filter(function(entry) {
					return entry.name !== name;
				});

				notify('已删除负载：' + name, 'info');
			}).catch(function(err) {
				notify('删除失败：' + errorMessage(err), 'error');
			}).then(function() {
				operationBusy = false;
				updateControls();
			});
		}

		function applyStatus(status) {
			status = status || {};
			running = !!status.running;
			enabled = !!status.enabled;
			const coldBoot = status.cold_boot || null;

			if (logEl) {
				const log = status.log || '';
				const atTop = logEl.scrollTop <= 1;
				const previousScrollTop = logEl.scrollTop;
				const previousHeight = logEl.scrollHeight;
				const lines = String(log).replace(/\r\n?/g, '\n').split('\n');
				if (lines.length && lines[lines.length - 1] === '')
					lines.pop();
				logEl.textContent = lines.reverse().join('\n');

				if (atTop || logEl.dataset.filled !== '1')
					logEl.scrollTop = 0;
				else {
					const grown = logEl.scrollHeight - previousHeight;
					if (grown > 0)
						logEl.scrollTop = previousScrollTop + grown;
				}
				logEl.dataset.filled = '1';
			}

			const state = status.state || null;
			let label = '空闲';
			let color = '#6b7280';

			if (running) {
				const phase = state && state.phase;
				if (phase === 'waiting_target') {
					label = '运行中 · 等待目标上线';
					color = '#2563eb';
				} else if (phase === 'standby') {
					label = '运行中 · 待机监控';
					color = '#2e7d32';
				} else if (phase === 'cooldown') {
					label = '运行中 · 等待重试';
					color = '#d97706';
				} else if (phase === 'injecting') {
					label = '运行中 · 注入中';
					color = '#d97706';
				} else if (phase === 'payload_wait') {
					label = '运行中 · 等待发送负载';
					color = '#d97706';
				} else if (phase === 'sending_payloads') {
					label = '运行中 · 发送负载';
					color = '#d97706';
				} else if (phase === 'cleanup') {
					label = '运行中 · 清理';
					color = '#2563eb';
				} else if (phase === 'preparing') {
					label = '运行中 · 准备';
					color = '#2563eb';
				} else if (phase === 'needs_cold_boot') {
					label = '等待冷启动';
					color = '#c62828';
				} else if (phase === 'starting') {
					label = '启动中';
					color = '#2563eb';
				} else {
					label = '运行中';
					color = '#2563eb';
				}
			} else if (state) {
				if (state.status === 'success') {
					label = '上次运行成功';
					color = '#2e7d32';
				} else if (state.status === 'partial') {
					label = '上次运行部分成功';
					color = '#d97706';
				} else if (state.status === 'failed') {
					label = '上次运行失败';
					color = '#c62828';
				} else if (state.status === 'stopped') {
					label = '已停止';
					color = '#6b7280';
				}
			}

			statusBadge.textContent = label;
			statusBadge.style.color = color;

			if (state) {
				statusMessage.textContent = state.message || (running ? '正在运行…' : '');
				statusMessage.style.display = statusMessage.textContent ? '' : 'none';

				statusDetail.textContent = state.detail || '';
				statusDetail.style.display = state.detail ? '' : 'none';

				const parts = [];
				if (state.target_ip)
					parts.push('IP ' + state.target_ip);
				if (state.target_mac)
					parts.push('MAC ' + state.target_mac);
				statusTarget.textContent = parts.length ? '目标：' + parts.join(' / ') : '';
				statusTarget.style.display = parts.length ? '' : 'none';

				statusUpdated.textContent = state.updated
					? '状态更新时间：' + new Date(state.updated * 1000).toLocaleString()
					: '';

				if (Array.isArray(state.payloads) && state.payloads.length > 0) {
					statusPayloadResults.style.display = '';
					statusPayloadResults.textContent = state.payloads.map(function(item) {
						return (item.ok ? '✓ ' : '✗ ') + item.name +
							(item.error ? '：' + item.error : '');
					}).join('\n');
				} else {
					statusPayloadResults.style.display = 'none';
					statusPayloadResults.textContent = '';
				}

				statusAutoDisable.style.display = state.auto_disable_failed ? '' : 'none';
			} else {
				statusMessage.textContent = running ? '正在启动…' : '注入未运行。';
				statusMessage.style.display = '';
				statusDetail.style.display = 'none';
				statusTarget.style.display = 'none';
				statusUpdated.textContent = '';
				statusPayloadResults.style.display = 'none';
				statusAutoDisable.style.display = 'none';
			}

			enabledWarning.style.display = (enabled && !running) ? '' : 'none';

			const waitingPayloads = running && state && state.phase === 'payload_wait';
			payloadNowButton.style.display = waitingPayloads ? '' : 'none';
			payloadNowButton.disabled = operationBusy;

			const needsColdBoot = !!(coldBoot ||
				(state && (state.needs_cold_boot || state.phase === 'needs_cold_boot')));
			if (coldBootButton) {
				coldBootButton.style.display = needsColdBoot ? '' : 'none';
				coldBootButton.disabled = coldBootBusy || operationBusy;
			}

			updateControls();
		}

		function numberChangeHandler(field, fallback) {
			return function(ev) {
				const raw = String(ev.target.value).trim();
				const n = raw === '' ? NaN : Number(raw);
				if (!isInteger(n)) {
					config[field] = fallback;
					ev.target.value = String(fallback);
				} else {
					config[field] = n;
				}
			};
		}

		function onSwitchChange(ev) {
			if (operationBusy) {
				ev.target.checked = running;
				return;
			}

			if (ev.target.checked)
				startFlow();
			else
				stopFlow();
		}

		function startFlow() {
			if (!validateForStart()) {
				switchInput.checked = running;
				return;
			}

			optimisticRunning = true;
			operationBusy = true;
			updateControls();

			saveConfig().then(function() {
				return callStart();
			}).then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : '启动失败');
				return delay(800);
			}).then(function() {
				return callStatus().then(function(status) {
					applyStatus(status);
					const state = status && status.state;
					if (status && !status.running && state && state.status === 'failed')
						notify('启动失败：' + (state.message || '未知错误'), 'error');
					else if (status && status.running)
						notify('已启用。', 'info');
					else
						notify('已发出启动请求，请稍候查看状态。', 'info');
				}, function() {
					notify('已发出启动请求，但暂时无法读取状态。', 'info');
				});
			}).catch(function(err) {
				notify('启动失败：' + errorMessage(err), 'error');
				return callStatus().then(function(status) {
					applyStatus(status);
				}).catch(function() {});
			}).then(function() {
				optimisticRunning = null;
				operationBusy = false;
				updateControls();
			});
		}

		function stopFlow() {
			optimisticRunning = false;
			operationBusy = true;
			updateControls();

			callStop().then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : '停止失败');
				return delay(300);
			}).then(function() {
				return callStatus().then(function(status) {
					applyStatus(status);
					notify(status.running ? '正在停止…' : '已停止。', 'info');
				}, function() {
					notify('已发出停止请求，但暂时无法读取状态。', 'info');
				});
			}).catch(function(err) {
				notify('停止失败：' + errorMessage(err), 'error');
				return callStatus().then(function(status) {
					applyStatus(status);
				}).catch(function() {});
			}).then(function() {
				optimisticRunning = null;
				operationBusy = false;
				updateControls();
			});
		}

		function onPayloadNow() {
			if (operationBusy)
				return;

			operationBusy = true;
			updateControls();

			callPayloadNow().then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : '立即发送失败');
				notify('已通知立即发送负载。', 'info');
				return delay(700).then(function() {
					return callStatus().then(function(status) {
						applyStatus(status);
					});
				});
			}).catch(function(err) {
				notify('立即发送失败：' + errorMessage(err), 'error');
				return callStatus().then(function(status) {
					applyStatus(status);
				}).catch(function() {});
			}).then(function() {
				operationBusy = false;
				updateControls();
			});
		}

		function onColdBootAck() {
			if (coldBootBusy || operationBusy)
				return;

			coldBootBusy = true;
			updateControls();

			callColdBootAck().then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : '操作失败');

				notify(result.had_marker
					? '已确认 PS5 重启，冷启动要求已清除。'
					: '没有待处理的冷启动要求。', 'info');

				return callStatus().then(function(status) {
					applyStatus(status);
				});
			}).catch(function(err) {
				notify('清除冷启动要求失败：' + errorMessage(err), 'error');
			}).then(function() {
				coldBootBusy = false;
				updateControls();
			});
		}

		function onPreflight() {
			if (preflightBusy)
				return;

			preflightBusy = true;
			preflightButton.disabled = true;
			preflightResultEl.style.display = '';
			preflightResultEl.textContent = '正在执行预检（不会启动注入）…';

			callPreflight().then(function(result) {
				if (!result || typeof result !== 'object')
					throw new Error('预检返回无效结果');

				if (result.ok === false && result.error) {
					preflightResultEl.textContent = '预检失败：' + result.error;
					return;
				}

				const checks = Array.isArray(result.checks) ? result.checks : [];
				const lines = [];

				lines.push(result.ok
					? '预检通过（仅检查，未执行注入）'
					: '预检发现问题（仅检查，未执行注入）');

				checks.forEach(function(item) {
					lines.push(
						(item.ok ? '✓ ' : '✗ ') + item.name +
						(item.detail ? '：' + item.detail : '') +
						(item.hint ? '（' + item.hint + '）' : '')
					);
				});

				preflightResultEl.textContent = lines.join('\n');
			}).catch(function(err) {
				preflightResultEl.textContent = '预检失败：' + errorMessage(err);
			}).then(function() {
				preflightBusy = false;
				preflightButton.disabled = false;
			});
		}

		function onDiagnostics() {
			if (diagnosticsBusy)
				return;

			diagnosticsBusy = true;
			diagnosticsButton.disabled = true;
			diagnosticsResultEl.style.display = '';
			diagnosticsResultEl.textContent = '正在生成诊断包…';

			callDiagnostics().then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : '生成诊断包失败');

				const lines = [];
				lines.push('诊断包已生成（' + Math.round((result.size || 0) / 1024) +
					' KB，已脱敏 MAC 地址）');
				if (result.url)
					lines.push('下载地址：' + window.location.origin + result.url);
				else if (result.file)
					lines.push('文件位置：' + result.file);
				lines.push('');
				lines.push(result.preview || '');
				diagnosticsResultEl.textContent = lines.join('\n');

				if (result.url) {
					diagnosticsResultEl.appendChild(E('a', {
						href: result.url,
						target: '_blank',
						rel: 'noopener',
						style: 'display:inline-block;margin-top:4px'
					}, '打开诊断包'));
				}
			}).catch(function(err) {
				diagnosticsResultEl.textContent = '生成诊断包失败：' + errorMessage(err);
			}).then(function() {
				diagnosticsBusy = false;
				diagnosticsButton.disabled = false;
			});
		}

		function refreshPldmgrUpdate(force) {
			if (pldmgrUpdateBusy)
				return Promise.resolve();

			pldmgrUpdateBusy = true;
			if (pldmgrUpdateButton)
				pldmgrUpdateButton.disabled = true;
			if (pldmgrUpdateText) {
				pldmgrUpdateText.textContent = '正在检查 pldmgr 更新…';
				pldmgrUpdateText.style.color = '#6b7280';
			}

			return callPldmgrUpdate(force ? '1' : '0').then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : '检查更新失败');

				if (pldmgrUpdateText) {
					if (result.update_available) {
						pldmgrUpdateText.textContent = '发现新版本 v' + result.latest +
							'（内置 v' + result.current + '）';
						pldmgrUpdateText.style.color = '#b45309';
					} else {
						pldmgrUpdateText.textContent = '已是最新版本（内置 v' + result.current +
							'，远端 v' + result.latest + '）';
						pldmgrUpdateText.style.color = '#2e7d32';
					}
				}

				if (pldmgrUpdateLink && result.url)
					pldmgrUpdateLink.href = result.url;
			}).catch(function(err) {
				if (pldmgrUpdateText) {
					pldmgrUpdateText.textContent = '检查失败：' + errorMessage(err);
					pldmgrUpdateText.style.color = '#c62828';
				}
			}).then(function() {
				pldmgrUpdateBusy = false;
				if (pldmgrUpdateButton)
					pldmgrUpdateButton.disabled = false;
			});
		}

		function onPldmgrUpdateClick() {
			refreshPldmgrUpdate(true);
		}

		function refreshUpstreamUpdate(force) {
			if (upstreamUpdateBusy)
				return Promise.resolve();

			upstreamUpdateBusy = true;
			if (upstreamUpdateButton)
				upstreamUpdateButton.disabled = true;
			if (upstreamUpdateText) {
				upstreamUpdateText.textContent = '正在检查上游更新…';
				upstreamUpdateText.style.color = '#6b7280';
				upstreamUpdateText.title = '';
			}

			return callUpstreamUpdate(force ? '1' : '0').then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : '检查更新失败');

				const current = result.current || {};
				const latest = result.latest || {};
				const currentLabel = (current.tag ? current.tag + ' · ' : '') +
					shortCommit(current.commit || '未知');

				if (upstreamUpdateText) {
					if (result.update_available) {
						upstreamUpdateText.textContent = '上游 main 有新提交 ' + shortCommit(latest.commit) +
							'（当前已验证快照 ' + currentLabel + '，升级需等插件新版本）';
						upstreamUpdateText.style.color = '#b45309';
					} else {
						upstreamUpdateText.textContent = '已验证快照与上游 main 一致（' + currentLabel + '）';
						upstreamUpdateText.style.color = '#2e7d32';
					}

					const titleParts = [];
					if (latest.date)
						titleParts.push(latest.date);
					if (latest.subject)
						titleParts.push(latest.subject);
					upstreamUpdateText.title = titleParts.join(' · ');
				}

				if (upstreamUpdateLink) {
					upstreamUpdateLink.href = result.update_available && result.compare_url
						? result.compare_url
						: (result.url || PS5BLU_URL);
					upstreamUpdateLink.textContent = result.update_available ? '查看差异' : '上游仓库';
				}
			}).catch(function(err) {
				if (upstreamUpdateText) {
					upstreamUpdateText.textContent = '检查失败：' + errorMessage(err);
					upstreamUpdateText.style.color = '#c62828';
				}
			}).then(function() {
				upstreamUpdateBusy = false;
				if (upstreamUpdateButton)
					upstreamUpdateButton.disabled = false;
			});
		}

		function onUpstreamUpdateClick() {
			refreshUpstreamUpdate(true);
		}

		function refreshPluginUpdate(force) {
			if (pluginUpdateBusy)
				return Promise.resolve();

			pluginUpdateBusy = true;
			if (pluginUpdateButton)
				pluginUpdateButton.disabled = true;
			if (pluginUpdateText) {
				pluginUpdateText.textContent = '正在检查插件更新…';
				pluginUpdateText.style.color = '#6b7280';
			}

			return callPluginUpdate(force ? '1' : '0').then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : '检查更新失败');

				if (pluginUpdateText) {
					if (result.update_available) {
						pluginUpdateText.textContent = '发现新版本 v' + result.latest +
							'（当前 v' + result.current + '）';
						pluginUpdateText.style.color = '#b45309';
					} else {
						pluginUpdateText.textContent = '已是最新版本（当前 v' + result.current +
							'，远端 v' + result.latest + '）';
						pluginUpdateText.style.color = '#2e7d32';
					}
				}

				if (pluginUpdateLink && result.url)
					pluginUpdateLink.href = result.url;
			}).catch(function(err) {
				if (pluginUpdateText) {
					pluginUpdateText.textContent = '检查失败：' + errorMessage(err);
					pluginUpdateText.style.color = '#c62828';
				}
			}).then(function() {
				pluginUpdateBusy = false;
				if (pluginUpdateButton)
					pluginUpdateButton.disabled = false;
			});
		}

		function onPluginUpdateClick() {
			refreshPluginUpdate(true);
		}

		function onSave() {
			if (isLocked())
				return;

			if (!validateForSave())
				return;

			operationBusy = true;
			optimisticRunning = null;
			updateControls();

			saveConfig().then(function() {
				return callStatus().then(function(status) {
					applyStatus(status);
					notify('设置已保存。', 'info');
				}, function() {
					notify('设置已保存，但暂时无法刷新状态。', 'info');
				});
			}).catch(function(err) {
				notify('保存失败：' + errorMessage(err), 'error');
			}).then(function() {
				operationBusy = false;
				updateControls();
			});
		}

		function onFileChosen(ev) {
			const files = ev.target.files;
			const file = files && files[0];
			ev.target.value = '';
			if (!file)
				return;
			uploadPayload(file);
		}

		function uploadPayload(file) {
			if (isLocked())
				return;

			if (!/\.elf$/i.test(file.name)) {
				notify('只能上传 .elf 文件。', 'error');
				return;
			}

			if (!file.size) {
				notify('文件为空。', 'error');
				return;
			}

			const name = sanitizePayloadName(file.name);
			const duplicate = payloadState.some(function(entry) {
				return entry.name === name;
			});

			if (duplicate) {
				notify('同名负载已存在：' + name + '。请先删除或重命名原文件。', 'error');
				return;
			}

			const form = new FormData();
			form.append('sessionid', L.env.sessionid);
			form.append('filename', PAYLOAD_DIR + '/' + name);
			form.append('filedata', file);

			operationBusy = true;
			optimisticRunning = null;
			updateControls();
			uploadStatus.textContent = '上传中…';

			request.post(L.env.cgi_base + '/cgi-upload', form, {
				progress: function(ev) {
					if (ev && ev.total)
						uploadStatus.textContent = '上传中 ' +
							Math.round((ev.loaded / ev.total) * 100) + '%';
				}
			}).then(function(res) {
				const reply = res.json();
				if (reply && reply.failure)
					throw new Error(typeof reply.failure === 'string' ? reply.failure : '上传失败');
				return true;
			}).then(function() {
				payloadState.push({
					name: name,
					size: file.size,
					exists: true,
					checked: true
				});

				const renamed = name !== file.name
					? '（原文件名 ' + file.name + '）'
					: '';

				uploadStatus.textContent = '已上传：' + name;
				notify('已上传 ' + name + renamed + '。请保存设置后生效。', 'info');
				renderPayloads();
			}).catch(function(err) {
				uploadStatus.textContent = '上传失败';
				notify('上传失败：' + errorMessage(err), 'error');
			}).then(function() {
				operationBusy = false;
				updateControls();
			});
		}

		function row(title, field, description) {
			const fieldNode = E('div', { class: 'cbi-value-field' }, [ field ]);

			if (description)
				fieldNode.appendChild(E('div', { class: 'cbi-value-description' }, description));

			return E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, title),
				fieldNode
			]);
		}

		switchInput = E('input', {
			type: 'checkbox',
			id: 'ps5blu-switch',
			class: 'cbi-input-checkbox',
			change: onSwitchChange
		});

		statusBadge = E('strong', {
			style: 'display:inline-block;font-size:110%;margin-bottom:4px'
		}, '空闲');
		statusMessage = E('div', {
			style: 'white-space:pre-wrap;word-break:break-word'
		}, '');
		statusTarget = E('div', { style: 'margin-top:4px' }, '');
		statusDetail = E('div', {
			style: 'margin-top:4px;white-space:pre-wrap;word-break:break-word;color:#b45309'
		}, '');
		statusPayloadResults = E('div', {
			style: 'margin-top:6px;white-space:pre-wrap;word-break:break-word'
		}, '');
		statusAutoDisable = E('div', {
			style: 'display:none;margin-top:4px;color:#b45309'
		}, '警告：本次运行结束后未能自动关闭 UCI enabled，请手动检查配置。');
		enabledWarning = E('div', {
			style: 'display:none;margin-top:4px;color:#b45309'
		}, '配置中已启用，但服务当前未运行；点击开关可重新启动。');
		statusUpdated = E('div', {
			style: 'margin-top:4px;color:#6b7280;font-size:90%'
		}, '');
		payloadNowButton = E('button', {
			type: 'button',
			class: 'btn cbi-button cbi-button-action',
			style: 'display:none;margin-top:8px',
			click: onPayloadNow
		}, '立即发送负载');
		coldBootButton = E('button', {
			type: 'button',
			id: 'ps5blu-cold-boot-button',
			class: 'btn cbi-button cbi-button-action',
			style: 'display:none;margin-top:8px',
			click: onColdBootAck
		}, '已重启 PS5（清除冷启动要求）');

		const ifaceNames = interfaces.slice();
		if (ifaceNames.indexOf(config.iface) < 0)
			ifaceNames.unshift(config.iface);
		ifaceSelect = E('select', {
			class: 'cbi-input-select',
			change: function(ev) {
				config.iface = ev.target.value;
			}
		}, ifaceNames.map(function(name) {
			return E('option', { value: name }, String(name));
		}));
		ifaceSelect.value = config.iface;
		configControls.push(ifaceSelect);

		const firmwareNames = firmwares.slice();
		if (firmwareNames.indexOf(config.firmware) < 0)
			firmwareNames.unshift(config.firmware);
		firmwareSelect = E('select', {
			class: 'cbi-input-select',
			change: function(ev) {
				config.firmware = ev.target.value;
			}
		}, firmwareNames.map(function(name) {
			return E('option', { value: name }, String(name));
		}));
		firmwareSelect.value = config.firmware;
		configControls.push(firmwareSelect);

		targetIpInput = E('input', {
			type: 'text',
			class: 'cbi-input-text',
			style: 'width:100%;max-width:320px',
			placeholder: '192.168.1.50',
			value: config.target_ip,
			autocomplete: 'off',
			spellcheck: 'false',
			change: function(ev) {
				config.target_ip = ev.target.value.trim();
			}
		});
		configControls.push(targetIpInput);

		targetMacInput = E('input', {
			type: 'text',
			class: 'cbi-input-text',
			style: 'width:100%;max-width:320px',
			placeholder: 'AA:BB:CC:DD:EE:FF',
			value: config.target_mac,
			autocomplete: 'off',
			spellcheck: 'false',
			change: function(ev) {
				config.target_mac = ev.target.value.trim();
			}
		});
		configControls.push(targetMacInput);

		timeoutInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			style: 'width:140px',
			min: '30',
			max: '86400',
			step: '1',
			value: config.timeout,
			change: numberChangeHandler('timeout', 900)
		});
		configControls.push(timeoutInput);

		payloadWaitInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			style: 'width:140px',
			min: '1',
			max: '600',
			step: '1',
			value: config.payload_wait,
			change: numberChangeHandler('payload_wait', 45)
		});
		configControls.push(payloadWaitInput);

		payloadDelayInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			style: 'width:140px',
			min: '0',
			max: '100',
			step: '1',
			value: config.payload_delay,
			change: numberChangeHandler('payload_delay', 2)
		});
		configControls.push(payloadDelayInput);

		payloadStartDelayInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			style: 'width:140px',
			min: '0',
			max: '600',
			step: '1',
			value: config.payload_start_delay,
			change: numberChangeHandler('payload_start_delay', 20)
		});
		configControls.push(payloadStartDelayInput);

		payloadMinTotalInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			style: 'width:140px',
			min: '0',
			max: '600',
			step: '1',
			value: config.payload_min_total,
					change: numberChangeHandler('payload_min_total', 15)
		});
		configControls.push(payloadMinTotalInput);

		pauseOdhcpdInput = E('input', {
			type: 'checkbox',
			class: 'cbi-input-checkbox',
			change: function(ev) {
				config.pause_odhcpd = ev.target.checked;
			}
		});
		pauseOdhcpdInput.checked = !!config.pause_odhcpd;
		configControls.push(pauseOdhcpdInput);

		standbyInput = E('input', {
			type: 'checkbox',
			class: 'cbi-input-checkbox',
			change: function(ev) {
				config.standby = ev.target.checked;
			}
		});
		standbyInput.checked = !!config.standby;
		configControls.push(standbyInput);

		ddpGateInput = E('input', {
			type: 'checkbox',
			class: 'cbi-input-checkbox',
			change: function(ev) {
				config.ddp_gate = ev.target.checked;
			}
		});
		ddpGateInput.checked = !!config.ddp_gate;
		configControls.push(ddpGateInput);

		verboseInput = E('input', {
			type: 'checkbox',
			class: 'cbi-input-checkbox',
			change: function(ev) {
				config.verbose = ev.target.checked;
			}
		});
		verboseInput.checked = !!config.verbose;
		configControls.push(verboseInput);

		saveButton = E('button', {
			type: 'button',
			class: 'btn cbi-button cbi-button-apply',
			click: onSave
		}, '保存设置');

		lockNote = E('div', {
			class: 'cbi-value-description',
			style: 'display:none;color:#b45309;margin-top:4px'
		}, '');

		fileInput = E('input', {
			type: 'file',
			accept: '.elf,.ELF',
			style: 'display:none',
			change: onFileChosen
		});

		uploadButton = E('button', {
			type: 'button',
			class: 'btn cbi-button cbi-button-action',
			click: function(ev) {
				ev.preventDefault();
				if (!isLocked())
					fileInput.click();
			}
		}, '选择 ELF 并上传');

		uploadStatus = E('span', {
			style: 'color:#6b7280;font-size:90%'
		}, '');

		payloadListEl = E('div', {});

		pluginUpdateText = E('span', {
			id: 'ps5blu-plugin-update-text',
			style: 'color:#6b7280'
		}, '正在检查插件更新…');
		pluginUpdateButton = E('button', {
			type: 'button',
			id: 'ps5blu-plugin-update-button',
			class: 'btn cbi-button cbi-button-action',
			click: onPluginUpdateClick
		}, '检查更新');
		pluginUpdateLink = E('a', {
			id: 'ps5blu-plugin-update-link',
			href: PLUGIN_RELEASES_URL,
			target: '_blank',
			rel: 'noopener'
		}, '发布页');

		upstreamUpdateText = E('span', {
			id: 'ps5blu-upstream-update-text',
			style: 'color:#6b7280'
		}, '正在检查上游更新…');
		upstreamUpdateButton = E('button', {
			type: 'button',
			id: 'ps5blu-upstream-update-button',
			class: 'btn cbi-button cbi-button-action',
			click: onUpstreamUpdateClick
		}, '检查更新');
		upstreamUpdateLink = E('a', {
			id: 'ps5blu-upstream-update-link',
			href: PS5BLU_URL,
			target: '_blank',
			rel: 'noopener'
		}, '上游仓库');

		pldmgrUpdateText = E('span', {
			id: 'ps5blu-pldmgr-update-text',
			style: 'color:#6b7280'
		}, '正在检查 pldmgr 更新…');
		pldmgrUpdateButton = E('button', {
			type: 'button',
			id: 'ps5blu-pldmgr-update-button',
			class: 'btn cbi-button cbi-button-action',
			click: onPldmgrUpdateClick
		}, '检查更新');
		pldmgrUpdateLink = E('a', {
			id: 'ps5blu-pldmgr-release-link',
			href: PLDMGR_URL + '/releases',
			target: '_blank',
			rel: 'noopener'
		}, '发布页');

		logEl = E('pre', {
			style: 'max-height:360px;overflow:auto;white-space:pre-wrap;word-break:break-all;' +
				'background:rgba(0,0,0,0.04);padding:8px;border-radius:4px;margin:0;font-size:90%'
		}, '');

		preflightButton = E('button', {
			type: 'button',
			id: 'ps5blu-preflight-button',
			class: 'btn cbi-button cbi-button-action',
			click: onPreflight
		}, '预检（不注入）');
		preflightResultEl = E('pre', {
			id: 'ps5blu-preflight-result',
			style: 'display:none;max-height:240px;overflow:auto;white-space:pre-wrap;word-break:break-word;' +
				'background:rgba(0,0,0,0.04);padding:8px;border-radius:4px;margin:6px 0 0;font-size:90%'
		}, '');
		diagnosticsButton = E('button', {
			type: 'button',
			id: 'ps5blu-diagnostics-button',
			class: 'btn cbi-button cbi-button-action',
			click: onDiagnostics
		}, '一键诊断包');
		diagnosticsResultEl = E('pre', {
			id: 'ps5blu-diagnostics-result',
			style: 'display:none;max-height:240px;overflow:auto;white-space:pre-wrap;word-break:break-word;' +
				'background:rgba(0,0,0,0.04);padding:8px;border-radius:4px;margin:6px 0 0;font-size:90%'
		}, '');

		const switchField = E('div', {}, [
			E('label', {
				style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer'
			}, [
				switchInput,
				E('span', {}, '开启 / 关闭')
			]),
			E('div', { class: 'cbi-value-description' }, '开启后按“待机监控”设置等待目标或进入待机；关闭“待机监控”时，一次注入完成后会自动关闭，避免继续影响 PS5 网络。')
		]);

		const statusField = E('div', {}, [
			statusBadge,
			statusMessage,
			statusTarget,
			statusDetail,
			payloadNowButton,
			coldBootButton,
			statusPayloadResults,
			statusAutoDisable,
			enabledWarning,
			statusUpdated
		]);

		const pauseOdhcpdField = E('label', {
			style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer'
		}, [
			pauseOdhcpdInput,
			E('span', {}, '注入期间暂停（结束后恢复）')
		]);

		const standbyField = E('label', {
			style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer'
		}, [
			standbyInput,
			E('span', {}, '检测到 pldmgr / elfldr 端口时暂停注入并待机')
		]);

		const ddpGateField = E('label', {
			style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer'
		}, [
			ddpGateInput,
			E('span', {}, '用 DDP 探测待机状态（PS5 开启“保持网络连接”时需要）')
		]);

		const verboseField = E('label', {
			style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer'
		}, [
			verboseInput,
			E('span', {}, '输出更多诊断信息')
		]);

		const statusSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, '运行状态'),
			row('启用注入', switchField, null),
			row('当前状态', statusField, null)
		]);

		const configSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, '配置'),
			E('div', { class: 'cbi-value-description' }, '本插件使用 IPv6 链路本地地址和 DHCPv6 注入，不修改上游网络；目标解析成功前不会发送 RA。'),
			row('网络接口', ifaceSelect, '目标 PS5 所在的 LAN 接口；必须具有 IPv6 链路本地地址。'),
			row('PS5 固件', firmwareSelect, '仅列出支持完整越狱的版本；14.00 只有用户态漏洞，14.42 已修复，均不在列表中。'),
			row('目标 IP', targetIpInput, '可选，IPv4。与 MAC 至少填写一个。'),
			row('目标 MAC', targetMacInput, '可选，支持 AA:BB:CC:DD:EE:FF 或 AA-BB-CC-DD-EE-FF。两者同时填写时会通过 ARP 严格校验为同一台设备。'),
			row('单次注入超时（秒）', timeoutInput, '范围 30–86400，默认 900。'),
			row('负载启动前等待（秒）', payloadStartDelayInput, '范围 0–600，默认 20。破解成功后等待该时间再发送 ELF，给 PS5 用户登录并进入主界面留出时间；若 PS5 已开启“自动登录”，可设为 5 秒或更小。实际等待还会受下一项“最短累计启动时间”约束。若开机停在用户选择界面，请在此时间内在 PS5 上按 PS 键登录。等待期间可在状态栏点击“立即发送负载”跳过。'),
			row('最短累计启动时间（秒）', payloadMinTotalInput, '范围 0–600，默认 11，0 表示关闭。从收到第一个 DHCPv6 Solicit 起计算，到发送第一个 ELF 为止至少等待该时间。上游加速破解后，固定等待可能来不及等 PS5 自动登录并进入主界面，导致 pldmgr 页面被系统切走；daemon 会读取上游输出的 Exploit time 并自动补足差额。'),
			row('elfldr 等待（秒）', payloadWaitInput, '范围 1–600，默认 45。等待第一个 ELF 端口就绪。'),
			row('负载间隔（秒）', payloadDelayInput, '范围 0–100，默认 2。相邻负载之间的等待。'),
			row('IPv6 服务', pauseOdhcpdField, '开启后，注入期间会暂停 odhcpd 并在结束后自动恢复。若局域网仍在使用 IPv6，请注意该短暂影响。'),
			row('待机监控', standbyField, '开启后持续检测目标 PS5 的 pldmgr（TCP 8084）和 elfldr（TCP 9021）：任一端口在线时只监控、不注入；端口都关闭且 PS5 在线时才注入。若开启了下方“DDP 待机检测”，注入前还会用 PS5 设备发现协议（DDP，UDP 9302）探测状态：PS5 处于待机（620 Server Standby）时暂停注入，开机后才注入。开启 DDP 待机检测时，从待机唤醒后会先等待约 10 秒让系统就绪并复查端口（端口恢复在线或 DDP 回到待机时继续监控），之后再决定是否注入；这段等待计入“最短累计启动时间”，不会与注入后的负载等待叠加。要让待机识别可靠，请在 PS5 设置中同时开启“保持网络连接”和“允许从网络开启 PS5”（两者不等价：保持网络可单独开启用于待机下载/更新，而网络唤醒需要两者都开启）。关闭后保持一次注入完成即自动关闭的行为。'),
			row('DDP 待机检测', ddpGateField, '开启后，待机监控会用 PS5 设备发现协议（DDP，UDP 9302）的只读 SRCH 探测 PS5 是否处于待机：回复 620 Server Standby 或未就绪时暂停注入，从待机唤醒后再等待约 10 秒让系统就绪并复查端口，避免在 PS5 启动过程中反复重试 ASLR。仅当 PS5 开启了“保持网络连接”（待机时仍留在网络上）时需要开启；未开启保持网络连接的 PS5 待机时会直接离线，关闭本项即遵循旧行为（只按端口/ping 判断），注入更快。'),
			row('详细日志', verboseField, null),
			row('保存', E('div', {}, [
				saveButton,
				lockNote,
				E('div', { class: 'cbi-value-description' }, '保存不会启动注入；点击上方开关才会启用。')
			]), null)
		]);

		const payloadSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, '负载管理'),
			E('div', { class: 'cbi-value-description' }, '勾选的 ELF 会在破解成功后，按列表从上到下的顺序发送到 PS5 的 elfldr（TCP 9021）。本包已内置 pldmgr.elf 并默认勾选；1.4.2 起内置的是官方 v0.6.7 原版未压缩文件。Payload Manager 启动后会按其自启动设置自动执行。其他 ELF 按需勾选，新上传的文件会追加到列表末尾。'),
			E('div', {
				style: 'display:flex;align-items:center;gap:8px;margin:8px 0'
			}, [
				fileInput,
				uploadButton,
				uploadStatus
			]),
			payloadListEl
		]);

		const pluginVersionText = initialStatus.version
			? '当前版本 v' + initialStatus.version + '。'
			: '';

		const pluginUpdateSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, '插件更新'),
			E('div', { class: 'cbi-value-description' },
				pluginVersionText +
				'这里通过路由器上的 curl 检查本插件 GitHub Releases 的最新版本；结果会缓存 6 小时。发现新版本后可从发布页下载，并在系统 → 软件包中上传安装。'),
			E('div', {
				style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:8px'
			}, [
				pluginUpdateText,
				pluginUpdateButton,
				pluginUpdateLink
			])
		]);

		const upstreamUpdateSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, '上游 ps5-blu-point 更新'),
			E('div', { class: 'cbi-value-description' },
				'本包同步上游 ps5-blu-point 的 main 分支代码。这里通过路由器上的 curl 检查 GitHub 上游最新提交，结果会缓存 6 小时。此处只做提示，不会直接在路由器上覆盖已适配的脚本；同步上游改动会随插件新版本发布。'),
			E('div', {
				style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:8px'
			}, [
				upstreamUpdateText,
				upstreamUpdateButton,
				upstreamUpdateLink,
				E('a', {
					href: PLUGIN_RELEASES_URL,
					target: '_blank',
					rel: 'noopener'
				}, '插件发布页')
			])
		]);

		const pldmgrUpdateSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'Payload Manager 更新'),
			E('div', { class: 'cbi-value-description' },
				'本包内置 Payload Manager v' + PLDMGR_VERSION +
				'（pldmgr.elf）。这里通过路由器的 curl 检查 GitHub 上的最新发布版本；结果会缓存 6 小时。发现新版本后可从发布页下载，或等待插件更新。'),
			E('div', {
				style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:8px'
			}, [
				pldmgrUpdateText,
				pldmgrUpdateButton,
				pldmgrUpdateLink
			])
		]);

		const logSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, '运行日志'),
			E('div', { class: 'cbi-value-description' }, '每次启动会重写日志；仅显示最后 32KB，最新日志在最上方。'),
			logEl
		]);

		const diagnosticsSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, '诊断与预检'),
			E('div', { class: 'cbi-value-description' },
				'预检只检查运行环境与配置，不会启动注入；一键诊断包会把版本、配置、接口、邻居表、防火墙、odhcpd、目标端口和日志打包为 /www 下的文本文件（MAC 地址已脱敏），便于反馈问题。'),
			E('div', {
				style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:8px'
			}, [
				preflightButton,
				diagnosticsButton
			]),
			preflightResultEl,
			diagnosticsResultEl
		]);

		const root = E('div', { class: 'cbi-map' }, [
			E('h2', {}, 'PS5 Blu-Point'),
			E('div', { class: 'cbi-map-descr' }, '通过 DHCPv6 注入 PS5 Blu-Point，支持端口待机监控，并在越狱成功后自动发送 ELF 负载；内置插件、上游 exploit 与 pldmgr 更新检测。'),
			statusSection,
			configSection,
			payloadSection,
			pluginUpdateSection,
			upstreamUpdateSection,
			pldmgrUpdateSection,
			diagnosticsSection,
			logSection,
			E('div', {
				class: 'cbi-value-description',
				style: 'margin-top:16px'
			}, [
				'插件版本 v' + (initialStatus.version || '未知') + '。',
				E('br', {}),
				'项目源码：',
				E('a', {
					href: PROJECT_URL,
					target: '_blank',
					rel: 'noopener'
				}, 'ssfly33/openwrt-ps5blu'),
				E('br', {}),
				'组件与上游：',
				E('a', {
					href: PS5BLU_URL,
					target: '_blank',
					rel: 'noopener'
				}, 'Gl0ttis/ps5-blu-point'),
				'；ELF 加载协议：',
				E('a', {
					href: ELFLDR_URL,
					target: '_blank',
					rel: 'noopener'
				}, 'ps5-payload-dev/elfldr'),
				'；内置 ',
				E('a', {
					href: PLDMGR_URL,
					target: '_blank',
					rel: 'noopener'
				}, 'Payload Manager'),
				'（GPL-3.0）。'
			])
		]);

		applyStatus(initialStatus);
		refreshPluginUpdate(false);
		refreshUpstreamUpdate(false);
		refreshPldmgrUpdate(false);

		poll.add(function() {
			if (operationBusy)
				return Promise.resolve();
			return callStatus().then(function(status) {
				applyStatus(status);
			}).catch(function() {});
		}, 3);

		return root;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
