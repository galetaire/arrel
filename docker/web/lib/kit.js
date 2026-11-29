'use strict';

// The ns2 setup kit: docker-compose.yml + knot.conf for a rented server, and
// the steps to run them.
const knot = require('./knot');

function missing(settings, zones) {
  return [
    !settings.homeIp && 'your home IP',
    !settings.vpsIp && 'the server\'s IP',
    !zones.length && 'a zone',
  ].filter(Boolean);
}

function steps(settings) {
  return [
    {title: 'Rent a small server', text: 'Any VPS with a fixed public IPv4 and Docker will do: 1 CPU and 512 MB are plenty. Enter its IP in Connection (ns2).'},
    {title: 'Open port 53', text: 'In the provider\'s firewall (and ufw, if it runs), allow UDP and TCP port 53 from anywhere.'},
    {title: 'Free port 53 on the server', text: 'Ubuntu and Debian cloud images run a local DNS stub on port 53. Turn its listener off, keeping the server\'s own DNS working:',
      code: 'sudo mkdir -p /etc/systemd/resolved.conf.d\nprintf "[Resolve]\\nDNSStubListener=no\\n" | sudo tee /etc/systemd/resolved.conf.d/arrel.conf\nsudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf\nsudo systemctl restart systemd-resolved'},
    {title: 'Copy the two files', text: 'Make a folder (for example ~/arrel-ns2) and put docker-compose.yml and knot.conf in it. knot.conf holds the transfer key: keep it private (chmod 600).'},
    {title: 'Start it', text: 'In that folder:', code: 'docker compose up -d && docker compose logs -f'},
    {title: 'Check', text: `The log shows each zone transferred from ns1 (${settings.homeIp || 'your home IP'}:${settings.primaryPort}). Then run the checks on each zone's page here.`},
    {title: 'After adding a zone', text: 'Download knot.conf again, replace it on the server and run: docker compose restart'},
  ];
}

function readme(current) {
  const {settings} = current;
  const lines = [
    '# ns2 for Arrel',
    '',
    'Knot DNS serving a signed copy of your Handshake zones. This server never',
    'gets the DNSSEC key: it can only serve what your Umbrel (ns1) signed.',
    '',
    `- ns1 (primary): ${settings.homeIp}:${settings.primaryPort}`,
    `- ns2 (this server): ${settings.vpsIp}:53`,
    `- Zones: ${current.zones.map(z => z.name).join(', ')}`,
    `- Image: ${knot.SECONDARY_IMAGE}`,
    '',
  ];
  steps(settings).forEach((step, i) => {
    lines.push(`## ${i + 1}. ${step.title}`, '', step.text, '');
    if (step.code) lines.push('```sh', step.code, '```', '');
  });
  return lines.join('\n');
}

function build(current) {
  const gaps = missing(current.settings, current.zones);
  if (gaps.length) return {ready: false, missing: gaps, steps: steps(current.settings)};
  return {
    ready: true,
    steps: steps(current.settings),
    files: {
      'docker-compose.yml': knot.secondaryCompose(),
      'knot.conf': knot.secondaryConfig(current),
      'README.md': readme(current),
    },
  };
}

module.exports = {build, missing};
