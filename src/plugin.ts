import { createHash } from 'node:crypto';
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
  serviceAccountName: ['Service account', 'Servisní účet'],
  automountServiceAccountToken: ['Mount service account token', 'Připojit token servisního účtu'],
  nodeName: ['Target node', 'Cílový uzel'], hostNetwork: ['Host network', 'Síť hostitele'],
  hostPID: ['Host PID namespace', 'PID hostitele'], hostIPC: ['Host IPC namespace', 'IPC hostitele'],
  restartPolicy: ['Restart policy', 'Pravidlo restartu'],
  activeDeadlineSeconds: ['Maximum run time (seconds)', 'Maximální doba běhu (sekundy)'],
  securityContext: ['Security context', 'Bezpečnostní nastavení'],
  volumes: ['Volumes and sources', 'Svazky a zdroje'],
  imagePullPolicy: ['Image pull policy', 'Pravidlo stahování obrazu'],
  args: ['Arguments', 'Argumenty'], workingDir: ['Working directory', 'Pracovní adresář'],
  resources: ['Resource requests and limits', 'Požadavky a limity prostředků'],
  env: ['Environment variables', 'Proměnné prostředí'],
  envFrom: ['Environment sources', 'Zdroje proměnných prostředí'],
  volumeMounts: ['Volume mounts', 'Připojení svazků'], ports: ['Ports', 'Porty'],
  labels: ['Labels', 'Štítky'], annotations: ['Annotations', 'Anotace'],
  nodeSelector: ['Node selector', 'Výběr uzlu'],
  tolerations: ['Tolerations', 'Tolerace'],
  imagePullSecrets: ['Image pull secrets', 'Tajné údaje pro stažení obrazu'],
  status: ['Status', 'Stav'],
  initContainers: ['Init containers', 'Init kontejnery'],
  ephemeralContainers: ['Ephemeral containers', 'Pomocné kontejnery'],
};

const SCOPE_HINTS: Readonly<Record<string, [string, string]>> = {
  pods_exec: [
    'A reusable grant permits other commands for one hour. Pod and namespace grants also permit other containers.',
    'Opakované schválení dovolí jiné příkazy po dobu jedné hodiny. Rozsah podu a namespace dovolí i jiné kontejnery.',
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

function parseManifest(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== 'string' || value.length > 1_000_000) return undefined;
  try {
    const documents = parseAllDocuments(value, { uniqueKeys: true });
    if (documents.length !== 1 || documents[0] === undefined || documents[0].errors.length > 0) return undefined;
    return object(documents[0].toJS({ maxAliasCount: 0 }));
  } catch { return undefined; }
}

function manifestTarget(value: unknown): Target | undefined {
  const manifest = parseManifest(value);
  try {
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

function display(value: unknown): JsonValue {
  return value === undefined ? '—' : value as JsonValue;
}

function summarizedReferences(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.map((entry) => {
    const item = object(entry);
    if (item === undefined) return 'Unrecognized entry';
    const name = identifier(item['name']) ?? 'unnamed';
    if (object(item['valueFrom'])?.['secretKeyRef'] !== undefined) {
      const ref = object(object(item['valueFrom'])?.['secretKeyRef']);
      return `${name}: Secret ${String(ref?.['name'] ?? '?')}/${String(ref?.['key'] ?? '?')}`;
    }
    if (item['valueFrom'] !== undefined) return `${name}: valueFrom`;
    return `${name}: literal value`;
  });
}

function containerSections(value: unknown, kind: 'container' | 'initContainer' | 'ephemeralContainer'): ApprovalSection[] {
  if (!Array.isArray(value)) return [];
  return value.map((entry, index) => {
    const container = object(entry);
    const name = identifier(container?.['name']) ?? `#${index + 1}`;
    const category = kind === 'initContainer' ? ['Init container', 'Init kontejner']
      : kind === 'ephemeralContainer' ? ['Ephemeral container', 'Pomocný kontejner']
      : ['Container', 'Kontejner'];
    if (container === undefined) return {
      id: `${kind}-${index}`,
      heading: msg(`section.${kind}`, `${category[0]}: ${name}`, `${category[1]}: ${name}`),
      fields: [field('status', 'Unrecognized container entry')], risk: 'danger' as const,
    };
    const containerFields: ApprovalField[] = [
      field('image', display(container['image'])),
      field('imagePullPolicy', display(container['imagePullPolicy'])),
      field('command', display(container['command'])),
      field('args', display(container['args'])),
    ];
    for (const key of ['workingDir', 'resources', 'securityContext'] as const) {
      if (container[key] !== undefined) containerFields.push(field(key, container[key] as JsonValue));
    }
    const env = summarizedReferences(container['env']);
    if (env.length > 0) containerFields.push(field('env', env));
    const envFrom = Array.isArray(container['envFrom']) ? container['envFrom'].map((source) => {
      const item = object(source);
      const secret = object(item?.['secretRef']);
      const configMap = object(item?.['configMapRef']);
      return secret !== undefined ? `Secret ${String(secret['name'] ?? '?')}`
        : configMap !== undefined ? `ConfigMap ${String(configMap['name'] ?? '?')}` : 'Other source';
    }) : [];
    if (envFrom.length > 0) containerFields.push(field('envFrom', envFrom));
    const mounts = Array.isArray(container['volumeMounts']) ? container['volumeMounts'].map((mount) => {
      const item = object(mount);
      return `${String(item?.['mountPath'] ?? '?')} ← ${String(item?.['name'] ?? '?')}${item?.['readOnly'] === true ? ' (read only)' : ''}`;
    }) : [];
    if (mounts.length > 0) containerFields.push(field('volumeMounts', mounts));
    if (container['ports'] !== undefined) containerFields.push(field('ports', container['ports'] as JsonValue));
    const security = object(container['securityContext']);
    const capabilities = object(security?.['capabilities']);
    const elevated = security?.['privileged'] === true || security?.['allowPrivilegeEscalation'] === true ||
      security?.['runAsUser'] === 0 || (Array.isArray(capabilities?.['add']) && capabilities['add'].length > 0);
    return {
      id: `${kind}-${index}`,
      heading: msg(`section.${kind}`, `${category[0]}: ${name}`, `${category[1]}: ${name}`),
      fields: containerFields, risk: elevated ? 'danger' as const : 'warning' as const,
    };
  });
}

function podSections(manifest: Record<string, unknown> | undefined): ApprovalSection[] | undefined {
  if (manifest?.['apiVersion'] !== 'v1' || manifest['kind'] !== 'Pod') return undefined;
  const spec = object(manifest['spec']);
  if (spec === undefined || !Array.isArray(spec['containers']) || spec['containers'].length === 0) return undefined;
  const containers = spec['containers'].map(object);
  if (containers.some((container) => container === undefined)) return undefined;
  const volumes = Array.isArray(spec['volumes']) ? spec['volumes'].map((entry) => {
    const volume = object(entry);
    if (volume === undefined) return 'Unrecognized volume';
    const [source] = Object.keys(volume).filter((key) => key !== 'name');
    const path = source === 'hostPath' ? `: ${String(object(volume['hostPath'])?.['path'] ?? '?')}` : '';
    return `${String(volume['name'] ?? '?')}: ${source ?? 'unknown'}${path}`;
  }) : [];
  const podFields: ApprovalField[] = [
    field('serviceAccountName', display(spec['serviceAccountName'])),
    field('automountServiceAccountToken', display(spec['automountServiceAccountToken'])),
  ];
  const metadata = object(manifest['metadata']);
  for (const key of ['labels', 'annotations'] as const) {
    if (metadata?.[key] !== undefined) podFields.push(field(key, metadata[key] as JsonValue));
  }
  for (const key of ['nodeName', 'nodeSelector', 'tolerations', 'hostNetwork', 'hostPID', 'hostIPC',
    'restartPolicy', 'activeDeadlineSeconds', 'securityContext', 'imagePullSecrets'] as const) {
    if (spec[key] !== undefined) podFields.push(field(key, spec[key] as JsonValue));
  }
  if (volumes.length > 0) podFields.push(field('volumes', volumes));
  const hostAccess = spec['hostNetwork'] === true || spec['hostPID'] === true || spec['hostIPC'] === true ||
    (Array.isArray(spec['volumes']) && spec['volumes'].some((entry) => object(entry)?.['hostPath'] !== undefined));
  const sections: ApprovalSection[] = [{
    id: 'pod', heading: msg('section.pod', 'Pod settings (— means not specified)', 'Nastavení Podu (— znamená neuvedeno)'),
    fields: podFields, risk: hostAccess ? 'danger' : 'warning',
  }];
  sections.push(...containerSections(containers, 'container'));
  sections.push(...containerSections(spec['initContainers'], 'initContainer'));
  sections.push(...containerSections(spec['ephemeralContainers'], 'ephemeralContainer'));
  sections.push({ id: 'fullManifest',
    heading: msg('section.fullManifest',
      'Review the full manifest in technical arguments before approval. Applying it can also change an existing Pod.',
      'Před schválením zkontrolujte úplný manifest v technických argumentech. Použití může změnit i existující Pod.'),
    fields: [], risk: 'warning' });
  return sections;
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
  // A missing context means the upstream's default context. Pin the omission so
  // the grant cannot also match a call targeting an explicit, different context.
  const context = identifier(args['context']);
  if (definition.scope === 'none' || (context === undefined && Object.hasOwn(args, 'context'))) return [];
  const target = definition.scope === 'resource' && toolName.startsWith('resources_')
    ? targetFor(toolName, args) : undefined;
  const namespace = target?.namespace ?? identifier(args['namespace']);
  if (namespace === undefined) return [];
  if (toolName === 'pods_exec' && identifier(args['name']) === undefined) return [];
  if (toolName === 'pods_top' && args['all_namespaces'] !== false) return [];
  if (toolName === 'helm_list' && args['all_namespaces'] === true) return [];
  if (toolName.startsWith('resources_') && target === undefined) return [];

  const predicates: Predicate[] = context === undefined
    ? [{ path: '/context', operator: 'exists', value: false }]
    : [{ path: '/context', operator: 'equals', value: context }];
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
  const contextLabel = context ?? 'default context';
  const contextPhraseCs = context === undefined ? 've výchozím kontextu' : `na ${context}`;
  const kindQualifier = target === undefined ? '' : ` (${target.apiVersion} ${target.kind})`;
  const scopes: ProposedGrantScope[] = [scope('namespace',
    `${definition.en}${kindQualifier} in ${namespace} on ${contextLabel}`,
    `${definition.cs}${kindQualifier} v ${namespace} ${contextPhraseCs}`, predicates)];
  const name = target?.name ?? identifier(args['name']);
  const canName = definition.scope === 'pod' || (definition.scope === 'resource' && toolName !== 'resources_list' &&
    !['tekton_pipeline_start', 'tekton_task_start'].includes(toolName));
  if (canName && name !== undefined) {
    const path = toolName === 'resources_create_or_update' ? '/target/name' : '/name';
    const kind = target?.kind ?? (definition.scope === 'pod' ? 'Pod'
      : toolName.includes('pipelinerun') ? 'PipelineRun'
      : toolName.includes('taskrun') ? 'TaskRun' : 'resource');
    const objectPredicates: Predicate[] = [...predicates, { path, operator: 'equals', value: name }];
    scopes.unshift(scope('object',
      `${definition.en}: ${kind} ${namespace}/${name} on ${contextLabel}`,
      `${definition.cs}: ${kind} ${namespace}/${name} ${contextPhraseCs}`,
      objectPredicates));
    const container = identifier(args['container']);
    if ((toolName === 'pods_exec' || toolName === 'pods_log') && container !== undefined) {
      scopes.unshift(scope('container',
        `${definition.en}: container ${namespace}/${name}/${container} on ${contextLabel}`,
        `${definition.cs}: kontejner ${namespace}/${name}/${container} ${contextPhraseCs}`,
        [...objectPredicates, { path: '/container', operator: 'equals', value: container }]));
    }
  }
  if (toolName === 'resources_create_or_update' && target?.apiVersion === 'v1' && target.kind === 'Pod' &&
      typeof normalized['manifestSha256'] === 'string') {
    scopes.unshift(scope('manifest',
      `This exact Pod manifest in ${namespace} on ${contextLabel}`,
      `Pouze tento manifest Podu v ${namespace} ${contextPhraseCs}`,
      [...predicates, { path: '/manifestSha256', operator: 'equals', value: normalized['manifestSha256'] }]));
  }
  return scopes;
}

export class KubernetesApprovalPlugin implements ApprovalPlugin {
  readonly id = 'kubernetes';
  readonly version = '1.1.0';
  readonly normalizationVersion = 2;

  async describe(input: PluginCallInput): Promise<PluginCallDescription> {
    const definition = TOOLS[input.toolName];
    if (definition === undefined) return createGenericDescription(input, 'kubernetes.tool_unknown');
    const args = record(input.arguments);
    const target = input.toolName.startsWith('resources_') ? targetFor(input.toolName, args) : undefined;
    const podSummary = input.toolName === 'resources_create_or_update' && target?.kind === 'Pod' && target.apiVersion === 'v1'
      ? podSections(parseManifest(args['resource'])) : undefined;
    const normalized: Record<string, JsonValue> = structuredClone(args);
    if (input.toolName === 'resources_create_or_update' && target !== undefined) {
      normalized['target'] = { ...target };
    }
    if (podSummary !== undefined && typeof args['resource'] === 'string') {
      normalized['manifestSha256'] = createHash('sha256').update(args['resource']).digest('hex');
    }
    if (input.toolName === 'resources_scale') normalized['operation'] = args['scale'] === undefined ? 'read' : 'write';
    const ordered = ['context', 'namespace', 'apiVersion', 'kind', 'name', 'action', 'command', 'container', 'image', 'scale'];
    const keys = [...ordered.filter((key) => Object.hasOwn(args, key)),
      ...Object.keys(args).filter((key) => !ordered.includes(key)).sort()];
    const fields = keys.filter((key) => podSummary === undefined || key !== 'resource')
      .map((key) => field(key, args[key]!));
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
    if (podSummary !== undefined) sections.push(...podSummary);
    if (hint !== undefined) sections.push({
      id: 'scope', heading: msg('section.scopeHint', hint[0], hint[1]), fields: [], risk: 'warning',
    });
    if (proposedScopes.length > 0 && !Object.hasOwn(args, 'context')) sections.push({
      id: 'defaultContext', heading: msg('section.defaultContext',
        'This grant follows the upstream default context. Changing that default can redirect later calls during the grant.',
        'Toto schválení používá výchozí kontext upstreamu. Jeho změna může během platnosti schválení přesměrovat další volání.'),
      fields: [], risk: 'warning',
    });
    if (Object.keys(args).length > 0) sections.push({
      id: 'technical', heading: msg('section.technical', 'All arguments', 'Všechny argumenty'),
      fields: [field('arguments', args)], risk: 'info',
    });
    return {
      source: 'plugin', normalizedContext: normalized,
      sensitivePaths: input.toolName === 'resources_create_or_update' ? ['/resource'] : [],
      title: podSummary !== undefined
        ? msg('tool.resources_create_or_update.pod',
          `Create or update Pod ${target!.namespace}/${target!.name ?? '(generated name)'}`,
          `Vytvořit nebo upravit Pod ${target!.namespace}/${target!.name ?? '(generované jméno)'}`)
        : msg(`tool.${input.toolName}`, definition.en, definition.cs),
      sections, proposedScopes,
    };
  }
}
