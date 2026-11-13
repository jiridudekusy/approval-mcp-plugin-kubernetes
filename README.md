# Approval MCP plugin: Kubernetes MCP Server

Presentation plugin for [Approval MCP](https://github.com/jiridudekusy/approval-mcp-wrapper), targeting [containers/kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server). It does not replace the Kubernetes MCP server or grant Kubernetes RBAC permissions.

## What an approval can cover

The wrapper's grant is always limited to the same agent, upstream, and MCP tool. This plugin also offers these one-hour scopes when the call explicitly supplies both `context` and `namespace`:

| Tools | Reusable scope |
| --- | --- |
| `pods_get`, `pods_log`, `pods_exec`, `pods_delete` | One pod, or any pod in the namespace |
| `pods_list_in_namespace`, `pods_run`, `events_list` | One namespace |
| `pods_top` | One pod or namespace, only when `all_namespaces=false` |
| `resources_get`, `resources_delete`, `resources_scale` | One named resource or namespace, pinned to `apiVersion` and `kind` |
| `resources_list` | One namespace, pinned to `apiVersion` and `kind` |
| `resources_create_or_update` | One named resource or namespace, pinned to the kind and API version parsed from one manifest |
| `helm_list` | One namespace, unless `all_namespaces=true` |
| Tekton pipeline and task tools | One namespace; named run tools can also target one run |

The `resources_scale` scope also pins whether the call reads or changes scale. The Tekton lifecycle scope pins its `action`. A pod scope refers to its namespace and name, not its UID; a recreated pod with the same name can match during the grant's one-hour lifetime. The scope does not limit the command run by `pods_exec`, the content of a manifest, or the image run by `pods_run`. Review those fields before approving a reusable scope.

The plugin offers no reusable scope when cluster context or namespace is omitted, when `pods_top` can span all namespaces, or when a resource kind is unknown or cluster scoped. For a manifest it only scopes a single, parseable YAML or JSON document of a known namespaced Kubernetes kind with explicit `metadata.namespace`. Multi-document manifests, lists, aliases, invalid YAML, unknown kinds, Helm install/uninstall, node operations, kubeconfig viewing, and unknown future tools require an individual approval unless an administrator deliberately selects the wrapper's **Whole tool (any arguments)** option.

**Whole tool** grants in the current Approval MCP UI can still be selected for one hour. They are broader than this plugin's scopes. The plugin cannot remove that option, configure profile policy, or enforce Kubernetes API access. If tool-wide grants must be forbidden for this upstream, the wrapper needs a policy/UI change. Kubernetes RBAC on the server's own credential is the actual cluster access boundary. Prefer a dedicated ServiceAccount with only the needed RoleBindings and avoid exposing a cluster-admin kubeconfig to the server.

## Set up

1. Run the upstream server with Streamable HTTP and connect it in **Upstreams**. Use a dedicated Kubernetes identity with appropriately scoped RBAC.
2. Publish this directory as a public GitHub repository. In **Plugins → Add plugin**, review and install the pinned commit. Select the plugin on the Kubernetes upstream.
3. In **Access → Profiles**, set sensitive tools such as `pods_exec`, `pods_delete`, `pods_run`, `resources_create_or_update`, `resources_delete`, `resources_scale`, Helm mutations, and Tekton mutations to **Require approval**. Set explicit allow or approval rules for read tools as desired. Unconfigured tools stay hidden.
4. Pass `context` and `namespace` explicitly in calls for which you want a reusable scope. Use **Allow once** for broad or ambiguous calls.

A presentation plugin only proposes scopes after profile policy has requested approval. It does not automatically turn on a tool or require approval. The upstream's `tools/list` includes RBAC requirement metadata, but Approval MCP's plugin API v1 does not pass `_meta` to plugins. This implementation uses a reviewed static tool map and intentionally does not generate Roles or RoleBindings. Dynamic RBAC setup would require a separate wrapper feature that consumes and validates that metadata.

## Development

Use Node.js 24:

```bash
npm ci --ignore-scripts
npm run verify
```

Commit the source, `package-lock.json`, generated `dist/plugin.mjs`, and `plugin.json` together. The build includes the YAML parser in the bundle and writes its SHA-256 to the manifest. `src/sdk` is a local copy of Approval MCP's plugin API v1 contracts for standalone type checking. Increment `normalizationVersion` whenever the normalized context or scope predicate meaning changes, so older grants cannot silently apply under new semantics.

The plugin shows Czech and English approval text and includes all supplied arguments for review. It marks the raw `resource` argument for redaction in journal argument fields. Approval MCP currently persists plugin presentation fields separately, so a manifest shown in the approval card can also appear in approval history; use a suitably protected wrapper installation for sensitive manifests. Unknown tools use the generic presentation without proposed scopes. Plugin code runs with the wrapper's privileges; install only reviewed code from a trusted repository.
