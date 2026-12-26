'use strict';

const NodeBBVersion = require(nodebb.require('./src/constants').paths.currentPackage).version;
const SpamBeGoneVersion = require('../package.json').version;

const VPNDetection = module.exports;

VPNDetection.api_key = '';

// https://docs.vpndetection.io/?utm_source=github&utm_medium=referral&utm_campaign=integration-nodebb-plugin-spam-be-gone
VPNDetection.check = async (ip) => {
	const response = await fetch(`https://api.vpndetection.io/${encodeURIComponent(ip)}`, {
		headers: {
			Authorization: `Bearer ${VPNDetection.api_key}`,
			'User-Agent': `NodeBB/${NodeBBVersion} | nodebb-plugin-spam-be-gone/${SpamBeGoneVersion}`,
		},
		signal: AbortSignal.timeout(5000),
	});
	const body = await response.json().catch(() => ({}));
	if (!response.ok) {
		throw new Error(`VPNDetection responded with ${response.status}: ${body.error || 'unknown error'}`);
	}
	// an answer without the flag is not a clean one
	if (typeof body.is_vpn !== 'boolean') {
		throw new Error('VPNDetection answered without its VPN flag');
	}

	const { location = {}, asn = {} } = body;
	return {
		vpn: body.is_vpn,
		tor: body.is_tor === true,
		country: [location.flag_emoji, location.country_name].filter(Boolean).join(' '),
		network: asn.asn ? `AS${asn.asn} ${asn.name || ''}`.trim() : '',
	};
};
