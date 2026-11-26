import { describe, expect, it } from 'vitest';

import { validatePluginDescription } from './sdk/validate-output.js';
import { KubernetesApprovalPlugin, TOOLS } from './plugin.js';
import type { JsonValue } from './sdk/index.js';

const plugin = new KubernetesApprovalPlugin();
function input(toolName: string, args: JsonValue = {}) {
  return { upstreamId: 'cluster-server', upstreamAlias: 'kubernetes', toolName, arguments: args };
}
async function describeCall(toolName: string, args: JsonValue = {}) {
  return validatePluginDescription(await plugin.describe(input(toolName, args)));
}

const target = { context: 'production', namespace: 'payments', name: 'api-7' };

describe('Kubernetes approval scopes', () => {
  it('validates a localized presentation for every recognized tool', async () => {
    for (const toolName of Object.keys(TOOLS)) {
      const result = await describeCall(toolName);
      expect(result.source, toolName).toBe('plugin');
      expect(result.title.fallback.cs, toolName).toBeTruthy();
    }
  });

  it('binds pod and namespace grants to an explicit cluster context', async () => {
    const result = await describeCall('pods_exec', { ...target, command: ['sh', '-c', 'id'] });
    expect(result.proposedScopes.map((scope) => scope.id)).toEqual(['object', 'namespace']);
    expect(result.proposedScopes[0]?.predicates).toEqual([
      { path: '/context', operator: 'equals', value: 'production' },
      { path: '/namespace', operator: 'equals', value: 'payments' },
      { path: '/name', operator: 'equals', value: 'api-7' },
    ]);
    expect(result.proposedScopes[0]?.durations).toEqual(['hour']);
    expect(result.sections[0]?.fields).toContainEqual(expect.objectContaining({ value: ['sh', '-c', 'id'] }));
    expect(result.sections.find((section) => section.id === 'scope')?.heading.fallback.cs)
      .toContain('jiné příkazy');
  });

  it('offers namespace, pod, and container scopes for pods_exec without a context argument', async () => {
    const result = await describeCall('pods_exec', {
      namespace: 'payments', name: 'api-7', container: 'web', command: ['sh'],
    });
    expect(result.proposedScopes.map((scope) => scope.id)).toEqual(['container', 'object', 'namespace']);
    expect(result.proposedScopes[0]?.predicates).toEqual([
      { path: '/context', operator: 'exists', value: false },
      { path: '/namespace', operator: 'equals', value: 'payments' },
      { path: '/name', operator: 'equals', value: 'api-7' },
      { path: '/container', operator: 'equals', value: 'web' },
    ]);
    expect(result.proposedScopes[1]?.predicates).not.toContainEqual(
      { path: '/container', operator: 'equals', value: 'web' },
    );
    expect(result.proposedScopes[2]?.predicates).toHaveLength(2);
    expect(result.proposedScopes[0]?.durations).toEqual(['hour']);
    expect(result.sections.find((section) => section.id === 'defaultContext')?.risk).toBe('warning');
  });

  it('pins the container and explicit context when both are provided', async () => {
    const result = await describeCall('pods_exec', { ...target, container: 'web', command: ['id'] });
    expect(result.proposedScopes.map((scope) => scope.id)).toEqual(['container', 'object', 'namespace']);
    expect(result.proposedScopes[0]?.predicates).toEqual([
      { path: '/context', operator: 'equals', value: 'production' },
      { path: '/namespace', operator: 'equals', value: 'payments' },
      { path: '/name', operator: 'equals', value: 'api-7' },
      { path: '/container', operator: 'equals', value: 'web' },
    ]);
  });

  it('does not offer a container scope when the container is implicit', async () => {
    const result = await describeCall('pods_exec', { namespace: 'payments', name: 'api-7', command: ['id'] });
    expect(result.proposedScopes.map((scope) => scope.id)).toEqual(['object', 'namespace']);
    expect((await describeCall('pods_log', { namespace: 'payments', name: 'api-7', container: 'web' })).proposedScopes
      .map((scope) => scope.id)).toEqual(['container', 'object', 'namespace']);
  });

  it.each([
    { namespace: 'payments', name: 'api-7', container: 'web', command: ['id'], context: null },
    { namespace: 'payments', container: 'web', command: ['id'] },
    { name: 'api-7', container: 'web', command: ['id'] },
  ])('does not offer an exec scope for ambiguous targets: %j', async (args) => {
    expect((await describeCall('pods_exec', args)).proposedScopes).toEqual([]);
  });

  it('offers namespace scopes without a context argument on a single-context server', async () => {
    const result = await describeCall('pods_list_in_namespace', { namespace: 'payments' });
    expect(result.proposedScopes[0]?.predicates).toEqual([
      { path: '/context', operator: 'exists', value: false },
      { path: '/namespace', operator: 'equals', value: 'payments' },
    ]);
  });

  it.each([
    [{ namespace: 'payments', name: 'api-7' }, 'missing context'],
    [{ context: 'production', name: 'api-7' }, 'missing namespace'],
    [{ context: 'production', namespace: 'payments', name: 'api-7', all_namespaces: true }, 'all namespaces'],
    [{ context: 'production', namespace: 'payments', name: 'api-7' }, 'default all namespaces'],
  ] as const)('never scopes pods_top with %s (%s)', async (args) => {
    expect((await describeCall('pods_top', args)).proposedScopes).toEqual([]);
  });

  it('scopes pods_top only with all_namespaces=false', async () => {
    expect((await describeCall('pods_top', { ...target, all_namespaces: false })).proposedScopes)
      .toHaveLength(2);
  });

  it('keeps a generic resource grant on one GVK and namespace', async () => {
    const result = await describeCall('resources_delete', {
      ...target, apiVersion: 'apps/v1', kind: 'Deployment',
    });
    expect(result.proposedScopes[0]?.predicates).toEqual([
      { path: '/context', operator: 'equals', value: 'production' },
      { path: '/apiVersion', operator: 'equals', value: 'apps/v1' },
      { path: '/kind', operator: 'equals', value: 'Deployment' },
      { path: '/namespace', operator: 'equals', value: 'payments' },
      { path: '/name', operator: 'equals', value: 'api-7' },
    ]);
  });

  it.each([
    ['v1', 'Namespace'], ['v1', 'Node'], ['rbac.authorization.k8s.io/v1', 'ClusterRole'],
    ['example.io/v1', 'UnknownKind'],
  ])('does not claim a namespace boundary for %s %s', async (apiVersion, kind) => {
    const result = await describeCall('resources_delete', { ...target, apiVersion, kind });
    expect(result.proposedScopes).toEqual([]);
  });

  it('derives manifest scopes from one known namespaced resource', async () => {
    const resource = 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: payments\nspec:\n  replicas: 2\n';
    const result = await describeCall('resources_create_or_update', { context: 'production', resource });
    expect(result.normalizedContext['target']).toEqual({
      apiVersion: 'apps/v1', kind: 'Deployment', namespace: 'payments', name: 'api',
    });
    expect(result.proposedScopes.map((scope) => scope.id)).toEqual(['object', 'namespace']);
    expect(result.proposedScopes[0]?.predicates.at(-1)).toEqual({
      path: '/target/name', operator: 'equals', value: 'api',
    });
    expect(result.sensitivePaths).toEqual(['/resource']);
  });

  it('shows a Pod apply request as reviewable settings and keeps the raw manifest collapsed', async () => {
    const resource = JSON.stringify({
      apiVersion: 'v1', kind: 'Pod',
      metadata: { name: 'jdk-promquery', namespace: 'monitoring' },
      spec: {
        nodeName: 'worker-2', automountServiceAccountToken: false,
        securityContext: { runAsNonRoot: true, runAsUser: 1337 },
        volumes: [{ name: 'host', hostPath: { path: '/var/run' } }],
        containers: [{ name: 'curl', image: 'docker.io/istio/proxyv2:1.28.2',
          imagePullPolicy: 'IfNotPresent', command: ['sleep', '3600'],
          resources: { requests: { cpu: '10m', memory: '32Mi' } },
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true },
          volumeMounts: [{ name: 'host', mountPath: '/host' }],
        }],
        initContainers: [{ name: 'prepare', image: 'busybox:1.36', command: ['true'] }],
      },
    });
    const result = await describeCall('resources_create_or_update', { resource });
    expect(result.title.fallback.cs).toContain('Vytvořit nebo upravit Pod monitoring/jdk-promquery');
    const request = result.sections.find((section) => section.id === 'request');
    expect(request?.fields.map((item) => item.label.fallback.cs)).toEqual(['Název', 'Namespace', 'Typ', 'Verze API']);
    expect(request?.fields.some((item) => item.value === resource)).toBe(false);
    const pod = result.sections.find((section) => section.id === 'pod');
    expect(pod?.risk).toBe('danger');
    expect(pod?.fields).toContainEqual(expect.objectContaining({ value: ['host: hostPath: /var/run'] }));
    const container = result.sections.find((section) => section.id === 'container-0');
    expect(container?.heading.fallback.cs).toBe('Kontejner: curl');
    expect(container?.fields).toContainEqual(expect.objectContaining({ value: 'docker.io/istio/proxyv2:1.28.2' }));
    expect(container?.fields).toContainEqual(expect.objectContaining({ value: ['sleep', '3600'] }));
    expect(result.sections.find((section) => section.id === 'initContainer-0')?.heading.fallback.cs)
      .toBe('Init kontejner: prepare');
    expect(result.sections.find((section) => section.id === 'technical')?.fields[0]?.value)
      .toEqual({ resource });
    expect(result.proposedScopes.map((scope) => scope.id)).toEqual(['manifest', 'object', 'namespace']);
    expect(result.proposedScopes[0]?.predicates).toContainEqual({
      path: '/manifestSha256', operator: 'equals', value: result.normalizedContext['manifestSha256'],
    });
    expect(result.proposedScopes[0]?.predicates[0]).toEqual({ path: '/context', operator: 'exists', value: false });
    const changed = await describeCall('resources_create_or_update', {
      resource: resource.replace('docker.io/istio/proxyv2:1.28.2', 'busybox:latest'),
    });
    expect(changed.normalizedContext['manifestSha256']).not.toBe(result.normalizedContext['manifestSha256']);
  });

  it('highlights elevated container privileges in a Pod summary', async () => {
    const resource = JSON.stringify({ apiVersion: 'v1', kind: 'Pod',
      metadata: { name: 'shell', namespace: 'monitoring' },
      spec: { containers: [{ name: 'shell', image: 'busybox',
        securityContext: { privileged: true, runAsUser: 0 } }] } });
    const result = await describeCall('resources_create_or_update', { resource });
    expect(result.sections.find((section) => section.id === 'container-0')?.risk).toBe('danger');
  });

  it.each([
    'apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\n',
    'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: payments\n  namespace: payments\n',
    'apiVersion: v1\nkind: Pod\nmetadata:\n  namespace: payments\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  namespace: payments\n',
    'apiVersion: v1\nkind: Pod\nkind: Secret\nmetadata:\n  namespace: payments\n',
    'apiVersion: v1\nkind: Pod\nmetadata:\n  namespace: &ns payments\n  name: *ns\n',
  ])('does not reuse approval for ambiguous manifest %s', async (resource) => {
    expect((await describeCall('resources_create_or_update', { context: 'production', resource })).proposedScopes)
      .toEqual([]);
  });

  it('separates reading and changing scale', async () => {
    const args = { ...target, apiVersion: 'apps/v1', kind: 'Deployment' };
    const read = await describeCall('resources_scale', args);
    const write = await describeCall('resources_scale', { ...args, scale: 3 });
    expect(read.normalizedContext['operation']).toBe('read');
    expect(write.normalizedContext['operation']).toBe('write');
    expect(read.proposedScopes[0]?.predicates).toContainEqual({ path: '/operation', operator: 'equals', value: 'read' });
    expect(write.proposedScopes[0]?.predicates).toContainEqual({ path: '/operation', operator: 'equals', value: 'write' });
  });

  it('separates Tekton lifecycle actions', async () => {
    const result = await describeCall('tekton_pipelinerun_lifecycle', { ...target, action: 'cancel' });
    expect(result.proposedScopes[0]?.predicates).toContainEqual({ path: '/action', operator: 'equals', value: 'cancel' });
  });

  it('does not offer reusable scopes for broad or chart-dependent actions', async () => {
    for (const name of ['pods_list', 'configuration_view', 'helm_install', 'helm_uninstall', 'nodes_log']) {
      expect((await describeCall(name, target)).proposedScopes, name).toEqual([]);
    }
    expect((await describeCall('helm_list', { ...target, all_namespaces: true })).proposedScopes).toEqual([]);
  });

  it('falls back safely for a future upstream tool', async () => {
    const result = await describeCall('new_powerful_tool', target);
    expect(result.source).toBe('generic');
    expect(result.proposedScopes).toEqual([]);
  });
});
