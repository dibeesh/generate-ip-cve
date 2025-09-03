const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

function ipv4ToHex(ip) {
	const parts = ip.split('.').map(Number);
	if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) {
		throw new Error(`Invalid IPv4 address: ${ip}`);
	}
	const value = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
	const hex = (value >>> 0).toString(16).padStart(8, '0');
	return `0x${hex}`;
}

function isPrivateOrReserved(o1, o2) {
	if (o1 === 10) return true; // 10.0.0.0/8
	if (o1 === 127) return true; // 127.0.0.0/8
	if (o1 === 0) return true; // 0.0.0.0/8
	if (o1 === 100 && o2 >= 64 && o2 <= 127) return true; // 100.64.0.0/10
	if (o1 === 169 && o2 === 254) return true; // 169.254.0.0/16
	if (o1 === 172 && o2 >= 16 && o2 <= 31) return true; // 172.16.0.0/12
	if (o1 === 192 && o2 === 168) return true; // 192.168.0.0/16
	if (o1 >= 224) return true; // 224.0.0.0+ (multicast/reserved)
	return false;
}

function generateRandomPublicIPv4() {
	while (true) {
		const o1 = Math.floor(Math.random() * 256);
		const o2 = Math.floor(Math.random() * 256);
		const o3 = Math.floor(Math.random() * 256);
		const o4 = Math.floor(Math.random() * 256);
		if (isPrivateOrReserved(o1, o2)) continue;
		if (o4 === 0 || o4 === 255) continue; // avoid network/broadcast in common subnets
		return `${o1}.${o2}.${o3}.${o4}`;
	}
}

function buildTargets(count) {
	const seen = new Set();
	while (seen.size < count) {
		const ip = generateRandomPublicIPv4();
		seen.add(ip);
	}
	return Array.from(seen).map(ip => ({ addr: ipv4ToHex(ip), ports: [80, 443] }));
}

function main() {
	const TARGET_COUNT = 10;
	const BATCH_COUNT = 1;

	const data = [];
	for (let i = 0; i < BATCH_COUNT; i++) {
		const targets = buildTargets(TARGET_COUNT);
		const job = {
			job_id: "0b3c8cce-091e-4f46-b76e-3b8c06921751",
			priority: 1,
			product: "fast_scan",
			target_count: TARGET_COUNT,
			targets,
			probes: [
				{ template_id: "CVE-2017-12542", params_blob: "" },
				{ template_id: "CVE-2017-3506", params_blob: "" },
				{ template_id: "CVE-2017-8046", params_blob: "" },
				{ template_id: "CVE-2018-13379", params_blob: "" },
				{ template_id: "CVE-2018-19410", params_blob: "" },
			  ],			  
			
			soft_timeout_ms: 500,
			hard_timeout_ms: 60000,
			auth_token: "0de5aef44bb2cd9...",
			timestamp: "2025-07-31T20:16:39.094325826+05:30",
			batch_id: uuidv4()
		};
		data.push(job);
	}

	const outPath = path.join(__dirname, 'sample_ip.json');
	fs.writeFileSync(outPath, JSON.stringify(data, null, '\t'), 'utf8');
	console.log(`Wrote ${data.length} batches x ${TARGET_COUNT} targets to ${outPath}`);
}

main();


