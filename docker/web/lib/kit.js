'use strict';

// The ns2 setup kit: docker-compose.yml + knot.conf for a rented server, and
// the steps to run them.
const knot = require('./knot');
const {links, isTunnel} = require('./records');

function missing(settings, zones) {
  const tunnel = isTunnel(settings);
  return [
    !tunnel && !settings.homeIp && 'your home IP',
    !settings.vpsIp && 'the server\'s public IP',
    tunnel && !settings.umbrelTunnelIp && 'this Umbrel\'s Tailscale address',
    tunnel && !settings.vpsTunnelIp && 'the server\'s Tailscale address',
    !zones.length && 'a zone',
  ].filter(Boolean);
}

// Tailscale's access rules (admin console, Access controls), for tailnets that restrict traffic
function tailscaleRules(settings) {
  const umbrel = settings.umbrelTunnelIp || '<Umbrel 100.x address>';
  const vps = settings.vpsTunnelIp || '<server 100.x address>';
  return JSON.stringify([
    {action: 'accept', src: [vps], dst: [`${umbrel}:${settings.tunnelPort}`]},
    {action: 'accept', src: [umbrel], dst: [`${vps}:53`]},
  ], null, 2);
}

function steps(settings) {
  const {primary, tunnel} = links(settings);
  const tunnelSteps = tunnel ? [
    {title: 'Connect it to the Umbrel with Tailscale', text: `The server in front of Castell already is. Enter both Tailscale addresses (100.x.y.z: "tailscale ip -4" on the server, and the Tailscale app on the Umbrel) in Connection. The server copies your zones from this Umbrel at ${primary.ip || '<Umbrel 100.x>'}:${primary.port}, and this Umbrel tells it about changes on its port 53, both inside the tailnet: nothing is forwarded on your router. If your Tailscale access rules restrict traffic (as Castell suggests for port 8443), add these two:`,
      code: tailscaleRules(settings)},
  ] : [];
  return [
    {title: 'Rent a small server', text: 'Any VPS with a fixed public IPv4 and Docker will do: 1 CPU and 512 MB are plenty, and it can be the one in front of Castell (Castell uses TCP 443, ns2 uses port 53). Enter its public IP in Connection (ns2).'},
    ...tunnelSteps,
    {title: 'Open port 53', text: 'In the provider\'s firewall (and ufw, if it runs), allow UDP and TCP port 53 from anywhere.'},
    {title: 'Free port 53 on the server, if needed', text: 'Check first with "sudo ss -lupnt \'sport = :53\'". If nothing is listening, skip this step: with Tailscale\'s MagicDNS (/etc/resolv.conf says nameserver 100.100.100.100) it must be skipped, or the server\'s own DNS breaks. If systemd-resolve is listening on 127.0.0.53 (Ubuntu and Debian cloud images), turn its stub off, keeping the server\'s own DNS working:',
      code: 'sudo mkdir -p /etc/systemd/resolved.conf.d\nprintf "[Resolve]\\nDNSStubListener=no\\n" | sudo tee /etc/systemd/resolved.conf.d/arrel.conf\nsudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf\nsudo systemctl restart systemd-resolved'},
    {title: 'Copy the two files', text: 'Make a folder (for example ~/arrel-ns2) and put docker-compose.yml and knot.conf in it. knot.conf holds the transfer key: keep it private (chmod 600).'},
    {title: 'Start it', text: 'In that folder:', code: 'docker compose up -d && docker compose logs -f'},
    {title: 'Check', text: `The log shows each zone transferred from ns1 (${primary.ip || (tunnel ? 'this Umbrel' : 'your home IP')}:${primary.port}). Then run the checks on each zone's page here.`},
    {title: 'After adding a zone', text: 'Download knot.conf again, replace it on the server and run: docker compose restart'},
  ];
}

function readme(current) {
  const {settings} = current;
  const {primary, tunnel} = links(settings);
  const lines = [
    '# ns2 for Arrel',
    '',
    'Knot DNS serving a signed copy of your Handshake zones. This server never',
    'gets the DNSSEC key: it can only serve what your Umbrel (ns1) signed.',
    '',
    `- ns1 (primary${tunnel ? ', hidden, over Tailscale' : ''}): ${primary.ip}:${primary.port}`,
    `- ns2 (this server): ${settings.vpsIp}:53${tunnel ? `, Tailscale ${settings.vpsTunnelIp}` : ''}`,
    `- Zones: ${current.zones.map(z => z.name).join(', ')}`,
    `- Image: ${knot.SECONDARY_IMAGE}`,
    '',
  ];
  steps(settings).forEach((step, i) => {
    lines.push(`## ${i + 1}. ${step.title}`, '', step.text, '');
    if (step.code) lines.push(step.code.startsWith('[') ? '```json' : '```sh', step.code, '```', '');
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
