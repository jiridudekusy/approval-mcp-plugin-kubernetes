import { parseAllDocuments } from 'yaml';

import { createGenericDescription } from './sdk/generic-plugin.js';
import type { ApprovalPlugin, PluginCallDescription, PluginCallInput } from './sdk/contracts.js';
import type {
  ApprovalField, ApprovalSection, JsonPrimitive, JsonValue, LocalizedMessage,
  Predicate, ProposedGrantScope,
} from './sdk/index.js';

type Risk = NonNullable<ApprovalSection['risk']>;
type Operation = 'read' | 'write' | 'delete' | 'execute';
interface ToolDefinition {
  en: string;
  cs: string;
  risk: Risk;
  operation: Operation;
  scope: 'none' | 'namespace' | 'pod' | 'resource';
}

function tool(en: string, cs: string, risk: Risk, operation: Operation, scope: ToolDefinition['scope']): ToolDefinition {
  return { en, cs, risk, operation, scope };
}

// Names and argument shapes checked against upstream's tools/list fixtures on 2026-11-13.
export const TOOLS: Readonly<Record<string, ToolDefinition>> = {
  api_resources_list: tool('Discover API resources', 'Zjistit dostupné API prostředky', 'info', 'read', 'none'),
  events_list: tool('List events', 'Vypsat události', 'info', 'read', 'namespace'),
  namespaces_list: tool('List namespaces', 'Vypsat namespace', 'info', 'read', 'none'),
  nodes_log: tool('Read node logs', 'Číst logy uzlu', 'warning', 'read', 'none'),
  nodes_stats_summary: tool('Read node statistics', 'Číst statistiky uzlu', 'info', 'read', 'none'),
  nodes_top: tool('Read node resource usage', 'Číst využití uzlů', 'info', 'read', 'none'),
  pods_delete: tool('Delete pod', 'Smazat pod', 'danger', 'delete', 'pod'),
  pods_exec: tool('Execute command in pod', 'Spustit příkaz v podu', 'danger', 'execute', 'pod'),
  pods_get: tool('Read pod', 'Číst pod', 'info', 'read', 'pod'),
  pods_list: tool('List pods in all namespaces', 'Vypsat pody ve všech namespace', 'warning', 'read', 'none'),
  pods_list_in_namespace: tool('List pods in namespace', 'Vypsat pody v namespace', 'info', 'read', 'namespace'),
  pods_log: tool('Read pod logs', 'Číst logy podu', 'warning', 'read', 'pod'),
  pods_run: tool('Run pod', 'Spustit pod', 'danger', 'write', 'namespace'),
  pods_top: tool('Read pod resource usage', 'Číst využití podů', 'info', 'read', 'pod'),
  projects_list: tool('List OpenShift projects', 'Vypsat projekty OpenShift', 'info', 'read', 'none'),
  resources_create_or_update: tool('Apply resource manifest', 'Použít manifest prostředku', 'danger', 'write', 'resource'),
  resources_delete: tool('Delete resource', 'Smazat prostředek', 'danger', 'delete', 'resource'),
  resources_get: tool('Read resource', 'Číst prostředek', 'info', 'read', 'resource'),
  resources_list: tool('List resources', 'Vypsat prostředky', 'info', 'read', 'resource'),
  resources_scale: tool('Get or change resource scale', 'Číst nebo změnit počet replik', 'warning', 'write', 'resource'),
  configuration_view: tool('Read kubeconfig', 'Číst kubeconfig', 'warning', 'read', 'none'),
  helm_install: tool('Install Helm chart', 'Instalovat Helm chart', 'danger', 'write', 'none'),
  helm_list: tool('List Helm releases', 'Vypsat Helm release', 'warning', 'read', 'namespace'),
  helm_uninstall: tool('Uninstall Helm release', 'Odinstalovat Helm release', 'danger', 'delete', 'none'),
  tekton_pipeline_start: tool('Start Tekton pipeline', 'Spustit Tekton pipeline', 'danger', 'write', 'resource'),
  tekton_pipelinerun_diagnose: tool('Diagnose Tekton run', 'Diagnostikovat běh Tekton', 'info', 'read', 'resource'),
  tekton_pipelinerun_lifecycle: tool('Change Tekton run', 'Změnit běh Tekton', 'danger', 'write', 'resource'),
  tekton_pipelinerun_logs: tool('Read Tekton run logs', 'Číst logy běhu Tekton', 'warning', 'read', 'resource'),
  tekton_task_start: tool('Start Tekton task', 'Spustit Tekton task', 'danger', 'write', 'resource'),
  tekton_taskrun_logs: tool('Read Tekton task logs', 'Číst logy úlohy Tekton', 'warning', 'read', 'resource'),
  tekton_taskrun_restart: tool('Restart Tekton task', 'Restartovat úlohu Tekton', 'danger', 'write', 'resource'),
};

const NAMESPACED_GVKS = new Set([
  'v1/Pod', 'v1/Service', 'v1/ConfigMap', 'v1/Secret', 'v1/ServiceAccount',
  'v1/PersistentVolumeClaim', 'v1/Endpoints', 'v1/Event', 'v1/ReplicationController',
  'apps/v1/Deployment', 'apps/v1/StatefulSet', 'apps/v1/DaemonSet', 'apps/v1/ReplicaSet',
  'batch/v1/Job', 'batch/v1/CronJob',
  'networking.k8s.io/v1/Ingress', 'networking.k8s.io/v1/NetworkPolicy',
  'rbac.authorization.k8s.io/v1/Role', 'rbac.authorization.k8s.io/v1/RoleBinding',
  'autoscaling/v1/HorizontalPodAutoscaler', 'autoscaling/v2/HorizontalPodAutoscaler',
  'policy/v1/PodDisruptionBudget', 'coordination.k8s.io/v1/Lease',
  'discovery.k8s.io/v1/EndpointSlice',
]);

const LABELS: Readonly<Record<string, [string, string]>> = {
  context: ['Cluster context', 'Kontext clusteru'], namespace: ['Namespace', 'Namespace'],
  name: ['Name', 'Název'], kind: ['Kind', 'Typ'], apiVersion: ['API version', 'Verze API'],
  resource: ['Manifest', 'Manifest'], command: ['Command', 'Příkaz'], container: ['Container', 'Kontejner'],
  image: ['Image', 'Obraz'], chart: ['Chart', 'Chart'], values: ['Values', 'Hodnoty'],
  action: ['Action', 'Akce'], scale: ['Replicas', 'Repliky'], all_namespaces: ['All namespaces', 'Všechny namespace'],
};

const SCOPE_HINTS: Readonly<Record<string, [string, string]>> = {
  pods_exec: [
    'A reusable pod grant permits other commands in this pod for one hour.',
    'Opakované schválení podu dovolí v tomto podu i jiné příkazy po dobu jedné hodiny.',
  ],
  pods_run: [
    'A namespace grant permits other images and exposed ports in this namespace for one hour.',
    'Schválení namespace dovolí po dobu jedné hodiny i jiné obrazy a vystavené porty.',
  ],
  resources_create_or_update: [
    'A reusable grant permits other manifest content for the same kind and target scope for one hour.',
    'Opakované schválení dovolí po dobu jedné hodiny i jiný obsah manifestu stejného typu v daném rozsahu.',
  ],
};

function msg(key: string, en: string, cs: string, params?: Readonly<Record<string, JsonPrimitive>>): LocalizedMessage {
  return { key: `kubernetes.${key}`, fallback: { en, cs }, ...(params === undefined ? {} : { params }) };
}

function record(value: JsonValue): Record<string, JsonValue> {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? structuredClone(value) : {};
}

function object(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined;
}

function identifier(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 && value.trim() === value ? value : undefined;
}

interface Target { apiVersion: string; kind: string; namespace: string; name?: string }

function manifestTarget(value: unknown): Target | undefined {
  if (typeof value !== 'string' || value.length > 1_000_000) return undefined;
  try {
    const documents = parseAllDocuments(value, { uniqueKeys: true });
    if (documents.length !== 1 || documents[0] === undefined || documents[0].errors.length > 0) return undefined;
    const manifest = object(documents[0].toJS({ maxAliasCount: 0 }));
    const metadata = object(manifest?.['metadata']);
    const apiVersion = identifier(manifest?.['apiVersion']);
    const kind = identifier(manifest?.['kind']);
    const namespace = identifier(metadata?.['namespace']);
    const name = identifier(metadata?.['name']);
    if (apiVersion === undefined || kind === undefined || namespace === undefined) return undefined;
    if (!NAMESPACED_GVKS.has(`${apiVersion}/${kind}`)) return undefined;
    return { apiVersion, kind, namespace, ...(name === undefined ? {} : { name }) };
  } catch { return undefined; }
}

function targetFor(toolName: string, args: Record<string, JsonValue>): Target | undefined {
  if (toolName === 'resources_create_or_update') return manifestTarget(args['resource']);
  const apiVersion = identifier(args['apiVersion']);
  const kind = identifier(args['kind']);
  const namespace = identifier(args['namespace']);
  if (apiVersion === undefined || kind === undefined || namespace === undefined ||
      !NAMESPACED_GVKS.has(`${apiVersion}/${kind}`)) return undefined;
  const name = identifier(args['name']);
  return { apiVersion, kind, namespace, ...(name === undefined ? {} : { name }) };
}

function field(key: string, value: JsonValue): ApprovalField {
  const [en, cs] = LABELS[key] ?? [key, key];
  return { label: msg(`field.${key}`, en, cs), value };
}

function scope(id: string, en: string, cs: string, predicates: Predicate[]): ProposedGrantScope {
  return { id, label: msg(`scope.${id}`, en, cs), predicates, durations: ['hour'] };
}

function scopesFor(toolName: string, definition: ToolDefinition, args: Record<string, JsonValue>, normalized: Record<string, JsonValue>): ProposedGrantScope[] {
  // An omitted context or namespace can change with kubeconfig; a reusable grant cannot pin either.
  const context = identifier(args['context']);
  if (context === undefined || definition.scope === 'none') return [];
  const target = definition.scope === 'resource' && toolName.startsWith('resources_')
    ? targetFor(toolName, args) : undefined;
  const namespace = target?.namespace ?? identifier(args['namespace']);
  if (namespace === undefined) return [];
  if (toolName === 'pods_top' && args['all_namespaces'] !== false) return [];
  if (toolName === 'helm_list' && args['all_namespaces'] === true) return [];
  if (toolName.startsWith('resources_') && target === undefined) return [];

  const predicates: Predicate[] = [{ path: '/context', operator: 'equals', value: context }];
  if (target !== undefined) {
    // Generic tools can address unrelated kinds; keep the exact GVK in every grant.
    const base = toolName === 'resources_create_or_update' ? '/target' : '';
    predicates.push(
      { path: `${base}/apiVersion`, operator: 'equals', value: target.apiVersion },
      { path: `${base}/kind`, operator: 'equals', value: target.kind },
      { path: `${base}/namespace`, operator: 'equals', value: namespace },
    );
  } else predicates.push({ path: '/namespace', operator: 'equals', value: namespace });
  if (toolName === 'resources_scale') {
    predicates.push({ path: '/operation', operator: 'equals', value: normalized['operation'] });
  }
  if (toolName === 'tekton_pipelinerun_lifecycle') {
    const action = identifier(args['action']);
    if (action === undefined) return [];
    predicates.push({ path: '/action', operator: 'equals', value: action });
  }
  const kindQualifier = target === undefined ? '' : ` (${target.apiVersion} ${target.kind})`;
  const scopes: ProposedGrantScope[] = [scope('namespace',
    `${definition.en}${kindQualifier} in ${namespace} on ${context}`,
    `${definition.cs}${kindQualifier} v ${namespace} na ${context}`, predicates)];
  const name = target?.name ?? identifier(args['name']);
  const canName = definition.scope === 'pod' || (definition.scope === 'resource' && toolName !== 'resources_list' &&
    !['tekton_pipeline_start', 'tekton_task_start'].includes(toolName));
  if (canName && name !== undefined) {
    const path = toolName === 'resources_create_or_update' ? '/target/name' : '/name';
    const kind = target?.kind ?? (definition.scope === 'pod' ? 'Pod'
      : toolName.includes('pipelinerun') ? 'PipelineRun'
      : toolName.includes('taskrun') ? 'TaskRun' : 'resource');
    scopes.unshift(scope('object',
      `${definition.en}: ${kind} ${namespace}/${name} on ${context}`,
      `${definition.cs}: ${kind} ${namespace}/${name} na ${context}`,
      [...predicates, { path, operator: 'equals', value: name }]));
  }
  return scopes;
}

export class KubernetesApprovalPlugin implements ApprovalPlugin {
  readonly id = 'kubernetes';
  readonly version = '1.0.0';
  readonly normalizationVersion = 1;

  async describe(input: PluginCallInput): Promise<PluginCallDescription> {
    const definition = TOOLS[input.toolName];
    if (definition === undefined) return createGenericDescription(input, 'kubernetes.tool_unknown');
    const args = record(input.arguments);
    const target = input.toolName.startsWith('resources_') ? targetFor(input.toolName, args) : undefined;
    const normalized: Record<string, JsonValue> = structuredClone(args);
    if (input.toolName === 'resources_create_or_update' && target !== undefined) {
      normalized['target'] = { ...target };
    }
    if (input.toolName === 'resources_scale') normalized['operation'] = args['scale'] === undefined ? 'read' : 'write';
    const ordered = ['context', 'namespace', 'apiVersion', 'kind', 'name', 'action', 'command', 'container', 'image', 'scale'];
    const keys = [...ordered.filter((key) => Object.hasOwn(args, key)),
      ...Object.keys(args).filter((key) => !ordered.includes(key)).sort()];
    const fields = keys.map((key) => field(key, args[key]!));
    if (target !== undefined && input.toolName === 'resources_create_or_update') {
      fields.unshift(field('namespace', target.namespace), field('kind', target.kind),
        field('apiVersion', target.apiVersion));
      if (target.name !== undefined) fields.unshift(field('name', target.name));
    }
    const proposedScopes = scopesFor(input.toolName, definition, args, normalized);
    const hint = proposedScopes.length > 0 ? SCOPE_HINTS[input.toolName] : undefined;
    const sections: ApprovalSection[] = [{
      id: 'request', heading: msg('section.request', 'Requested Kubernetes operation', 'Požadovaná operace v Kubernetes'),
      fields, risk: definition.risk,
    }];
    if (hint !== undefined) sections.push({
      id: 'scope', heading: msg('section.scopeHint', hint[0], hint[1]), fields: [], risk: 'warning',
    });
    if (Object.keys(args).length > 0) sections.push({
      id: 'technical', heading: msg('section.technical', 'All arguments', 'Všechny argumenty'),
      fields: [field('arguments', args)], risk: 'info',
    });
    return {
      source: 'plugin', normalizedContext: normalized,
      sensitivePaths: input.toolName === 'resources_create_or_update' ? ['/resource'] : [],
      title: msg(`tool.${input.toolName}`, definition.en, definition.cs),
      sections, proposedScopes,
    };
  }
}
