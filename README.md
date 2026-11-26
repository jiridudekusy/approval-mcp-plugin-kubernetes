# Approval MCP plugin: Kubernetes MCP Server

Presentation plugin for [Approval MCP](https://github.com/jiridudekusy/approval-mcp-wrapper), targeting [containers/kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server). It does not replace the Kubernetes MCP server or grant Kubernetes RBAC permissions.

## What an approval can cover

The wrapper's grant is always limited to the same agent, upstream, and MCP tool. This plugin also offers these one-hour scopes when the call explicitly supplies `namespace`. An explicit `context` is pinned to its value; when the upstream omits `context` (as it may on a single-context server), the grant is pinned to the omission and follows that upstream's default context:

| Tools | Reusable scope |
| --- | --- |
| `pods_get`, `pods_delete` | One pod, or any pod in the namespace |
| `pods_exec`, `pods_log` | One explicitly named container in a pod, one pod, or any pod in the namespace |
| `pods_list_in_namespace`, `pods_run`, `events_list` | One namespace |
| `pods_top` | One pod or namespace, only when `all_namespaces=false` |
| `resources_get`, `resources_delete`, `resources_scale` | One named resource or namespace, pinned to `apiVersion` and `kind` |
| `resources_list` | One namespace, pinned to `apiVersion` and `kind` |
| `resources_create_or_update` | One named resource or namespace, pinned to the kind and API version parsed from one manifest; Pod manifests also offer an exact-manifest scope first |
| `helm_list` | One namespace, unless `all_namespaces=true` |
| Tekton pipeline and task tools | One namespace; named run tools can also target one run |

The `resources_scale` scope also pins whether the call reads or changes scale. The Tekton lifecycle scope pins its `action`. A pod scope refers to its namespace and name, not its UID; a recreated pod with the same name can match during the grant's one-hour lifetime. A container scope additionally pins its name, but does not limit the command run by `pods_exec`. Pod and namespace scopes allow other containers. Manifest scopes do not limit the manifest content or the image run by `pods_run`. Review those fields before approving a reusable scope.

The plugin offers no reusable scope when namespace is omitted, when an explicitly supplied context is invalid, when `pods_top` can span all namespaces, or when a resource kind is unknown or cluster scoped. A contextless grant can follow a changed upstream default context during its one-hour lifetime. Use a fixed single-context kubeconfig or pass `context` explicitly for multi-cluster installations. For a manifest the plugin only scopes a single, parseable YAML or JSON document of a known namespaced Kubernetes kind with explicit `metadata.namespace`. Multi-document manifests, lists, aliases, invalid YAML, unknown kinds, Helm install/uninstall, node operations, kubeconfig viewing, and unknown future tools require an individual approval unless an administrator deliberately selects the wrapper's **Whole tool (any arguments)** option.

**Whole tool** grants in the current Approval MCP UI can still be selected for one hour. They are broader than this plugin's scopes. The plugin cannot remove that option, configure profile policy, or enforce Kubernetes API access. If tool-wide grants must be forbidden for this upstream, the wrapper needs a policy/UI change. Kubernetes RBAC on the server's own credential is the actual cluster access boundary. Prefer a dedicated ServiceAccount with only the needed RoleBindings and avoid exposing a cluster-admin kubeconfig to the server.

## Set up

1. Run the upstream server with Streamable HTTP and connect it in **Upstreams**. Use a dedicated Kubernetes identity with appropriately scoped RBAC.
2. Publish this directory as a public GitHub repository. In **Plugins → Add plugin**, review and install the pinned commit. Select the plugin on the Kubernetes upstream.
3. In **Access → Profiles**, set sensitive tools such as `pods_exec`, `pods_delete`, `pods_run`, `resources_create_or_update`, `resources_delete`, `resources_scale`, Helm mutations, and Tekton mutations to **Require approval**. Set explicit allow or approval rules for read tools as desired. Unconfigured tools stay hidden.
4. Pass `namespace` explicitly. For `pods_exec`, also pass `container` to get the narrowest scope. Pass `context` explicitly on multi-cluster servers. Use **Allow once** for broad or ambiguous calls.

A presentation plugin only proposes scopes after profile policy has requested approval. It does not automatically turn on a tool or require approval. The upstream's `tools/list` includes RBAC requirement metadata, but Approval MCP's plugin API v1 does not pass `_meta` to plugins. This implementation uses a reviewed static tool map and intentionally does not generate Roles or RoleBindings. Dynamic RBAC setup would require a separate wrapper feature that consumes and validates that metadata.

## Development

Use Node.js 24:

```bash
npm ci --ignore-scripts
npm run verify
```

Commit the source, `package-lock.json`, generated `dist/plugin.mjs`, and `plugin.json` together. The build includes the YAML parser in the bundle and writes its SHA-256 to the manifest. `src/sdk` is a local copy of Approval MCP's plugin API v1 contracts for standalone type checking. Increment `normalizationVersion` whenever the normalized context or scope predicate meaning changes, so older grants cannot silently apply under new semantics.

The plugin shows Czech and English approval text and includes all supplied arguments for review. For a valid Pod manifest, the main card shows the Pod target, service account, host access, volumes, and each regular, init, or ephemeral container's image, command, resources, and security settings. The default reusable scope for Pod apply is the exact manifest bytes, identified by a SHA-256 digest; changing the manifest requires another approval. Broader Pod or namespace scopes remain selectable and can cover different manifest contents. The full manifest remains under **Technical arguments**; review it because the summary does not cover every Kubernetes field. The plugin marks the raw `resource` argument for redaction in journal argument fields. Approval MCP currently persists plugin presentation fields separately, so the manifest can also appear in approval history; use a suitably protected wrapper installation for sensitive manifests. Unknown tools use the generic presentation without proposed scopes. Plugin code runs with the wrapper's privileges; install only reviewed code from a trusted repository.
