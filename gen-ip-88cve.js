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
				{ template_id: "CVE-2019-11510", params_blob: "" },
				{ template_id: "CVE-2019-16057", params_blob: "" },
				{ template_id: "CVE-2019-16920", params_blob: "" },
				{ template_id: "CVE-2019-19781", params_blob: "" },
				{ template_id: "CVE-2019-2725", params_blob: "" },
				{ template_id: "CVE-2019-2729", params_blob: "" },
				{ template_id: "CVE-2019-3396", params_blob: "" },
				{ template_id: "CVE-2019-7256", params_blob: "" },
				{ template_id: "CVE-2019-7481", params_blob: "" },
				{ template_id: "CVE-2020-0618", params_blob: "" },
				{ template_id: "CVE-2020-14882", params_blob: "" },
				{ template_id: "CVE-2020-17519", params_blob: "" },
				{ template_id: "CVE-2020-3452", params_blob: "" },
				{ template_id: "CVE-2020-5902", params_blob: "" },
				{ template_id: "CVE-2021-21972", params_blob: "" },
				{ template_id: "CVE-2021-21985", params_blob: "" },
				{ template_id: "CVE-2021-22005", params_blob: "" },
				{ template_id: "CVE-2021-22986", params_blob: "" },
				{ template_id: "CVE-2021-26084", params_blob: "" },
				{ template_id: "CVE-2021-26855", params_blob: "" },
				{ template_id: "CVE-2021-33558", params_blob: "" },
				{ template_id: "CVE-2021-34473", params_blob: "" },
				{ template_id: "CVE-2021-40438", params_blob: "" },
				{ template_id: "CVE-2021-40539", params_blob: "" },
				{ template_id: "CVE-2021-41773", params_blob: "" },
				{ template_id: "CVE-2021-44077", params_blob: "" },
				{ template_id: "CVE-2021-44228", params_blob: "" },
				{ template_id: "CVE-2021-44529", params_blob: "" },
				{ template_id: "CVE-2021-45046", params_blob: "" },
				{ template_id: "CVE-2022-1388", params_blob: "" },
				{ template_id: "CVE-2022-21587", params_blob: "" },
				{ template_id: "CVE-2022-22954", params_blob: "" },
				{ template_id: "CVE-2022-22965", params_blob: "" },
				{ template_id: "CVE-2022-26134", params_blob: "" },
				{ template_id: "CVE-2022-26352", params_blob: "" },
				{ template_id: "CVE-2022-27593", params_blob: "" },
				{ template_id: "CVE-2022-28219", params_blob: "" },
				{ template_id: "CVE-2022-30525", params_blob: "" },
				{ template_id: "CVE-2022-35405", params_blob: "" },
				{ template_id: "CVE-2022-36537", params_blob: "" },
				{ template_id: "CVE-2022-36804", params_blob: "" },
				{ template_id: "CVE-2022-37042", params_blob: "" },
				{ template_id: "CVE-2022-40684", params_blob: "" },
				{ template_id: "CVE-2022-47966", params_blob: "" },
				{ template_id: "CVE-2022-47986", params_blob: "" },
				{ template_id: "CVE-2023-0669", params_blob: "" },
				{ template_id: "CVE-2023-20198", params_blob: "" },
				{ template_id: "CVE-2023-22515", params_blob: "" },
				{ template_id: "CVE-2023-22518", params_blob: "" },
				{ template_id: "CVE-2023-22527", params_blob: "" },
				{ template_id: "CVE-2023-26360", params_blob: "" },
				{ template_id: "CVE-2023-27350", params_blob: "" },
				{ template_id: "CVE-2023-29298", params_blob: "" },
				{ template_id: "CVE-2023-29300", params_blob: "" },
				{ template_id: "CVE-2023-34362", params_blob: "" },
				{ template_id: "CVE-2023-36844", params_blob: "" },
				{ template_id: "CVE-2023-36845", params_blob: "" },
				{ template_id: "CVE-2023-3722", params_blob: "" },
				{ template_id: "CVE-2023-38205", params_blob: "" },
				{ template_id: "CVE-2023-41265", params_blob: "" },
				{ template_id: "CVE-2023-41266", params_blob: "" },
				{ template_id: "CVE-2023-42793", params_blob: "" },
				{ template_id: "CVE-2023-43208", params_blob: "" },
				{ template_id: "CVE-2023-46747", params_blob: "" },
				{ template_id: "CVE-2023-46805", params_blob: "" },
				{ template_id: "CVE-2023-47246", params_blob: "" },
				{ template_id: "CVE-2023-4966", params_blob: "" },
				{ template_id: "CVE-2023-7028", params_blob: "" },
				{ template_id: "CVE-2024-0012", params_blob: "" },
				{ template_id: "CVE-2024-1709", params_blob: "" },
				{ template_id: "CVE-2024-21887", params_blob: "" },
				{ template_id: "CVE-2024-21893", params_blob: "" },
				{ template_id: "CVE-2024-24919", params_blob: "" },
				{ template_id: "CVE-2024-27198", params_blob: "" },
				{ template_id: "CVE-2024-28987", params_blob: "" },
				{ template_id: "CVE-2024-29824", params_blob: "" },
				{ template_id: "CVE-2024-3400", params_blob: "" },
				{ template_id: "CVE-2024-38856", params_blob: "" },
				{ template_id: "CVE-2024-4577", params_blob: "" },
				{ template_id: "CVE-2024-50623", params_blob: "" },
				{ template_id: "CVE-2024-51567", params_blob: "" },
				{ template_id: "CVE-2024-7593", params_blob: "" },
				{ template_id: "CVE-2024-8963", params_blob: "" }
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


