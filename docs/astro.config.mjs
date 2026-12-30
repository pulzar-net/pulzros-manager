// The pulzros-manager docs: Starlight with the shared Pulzr theme
// (github.com/pulzar-net/docs-theme). Pages are in src/content/docs.
// .github/workflows/docs.yml bundles the spec into public/spec before the
// build, for the API reference, and copies the schema files to public/schemas.
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { pulzarPlugins } from '@pulzr/docs-theme';

export default defineConfig({
	site: 'https://oss.pulzr.net',
	base: '/pulzros-manager',
	// Pages are page.html, as GitHub Pages serves them.
	build: { format: 'file' },
	integrations: [
		starlight({
			title: 'pulzros-manager',
			description: 'Manage PulzrOS gateways: the protocol a gateway speaks to its manager, and a Python library and reference server built on it.',
			plugins: pulzarPlugins({
				project: 'pulzros-manager',
				linkExclude: ['/pulzros-manager/spec/**', '/pulzros-manager/schemas/**'],
				tabs: [
					{
						label: 'Guide',
						link: '/pulzros-manager/introduction',
						items: [
							{ label: 'Guide', items: ['introduction', 'alone', 'reference-server', 'build-a-manager'] },
							{ label: 'Protocol', items: ['protocol', 'trust', 'versioning'] },
						],
					},
				],
				api: {
					label: 'API reference',
					path: 'api-reference',
					sources: [
						{ title: 'Gateway to manager (HTTPS)', url: '/pulzros-manager/spec/manager.json' },
						{ title: 'Management channel (MQTT)', url: '/pulzros-manager/spec/mgmt.json' },
						{ title: 'Gateway console API', url: '/pulzros-manager/spec/gateway.json' },
						{ title: 'Holding hardware', url: '/pulzros-manager/spec/holds.json' },
						{ title: 'gateway-link internal API', url: '/pulzros-manager/spec/link.json' },
						{ title: 'SSH front door decisions', url: '/pulzros-manager/spec/gate.json' },
					],
				},
			}),
		}),
	],
});
