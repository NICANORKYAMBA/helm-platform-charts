# 2. The template language

Helm templates are Go templates plus about 70 helper functions from the Sprig library and Helm itself. Everything between `{{` and `}}` is code; everything else is copied to the output as it is.

This chapter covers only what the templates in this repository use.

## The dot: where you are

`.` is the **current context**. At the top of a template it holds everything Helm passes in:

| Expression | What it is |
|---|---|
| `.Values` | the merged values |
| `.Chart.Name`, `.Chart.Version`, `.Chart.AppVersion` | fields from `Chart.yaml` |
| `.Release.Name`, `.Release.Namespace`, `.Release.Service` | the release being rendered (`.Release.Service` is always `Helm`) |

Inside `with` and `range`, `.` changes to the thing being looped over or tested. `$` always means the top-level context, so `$.Release.Name` still works inside a loop.

```yaml
{{- range $key, $value := .Values.config }}
  {{ $key }}: {{ $value | toString | quote }}
{{- end }}
```

## Whitespace control: the dashes

`{{-` removes whitespace (including newlines) **before** the tag; `-}}` removes it **after**. Without them, every `if` and `end` leaves a blank line in the YAML. You will see `{{-` almost everywhere.

## Pipelines

`|` passes the result of one function into the next, as its **last** argument:

```yaml
{{ .Values.image.tag | default .Chart.AppVersion | toString | quote }}
# same as: quote (toString (default .Chart.AppVersion .Values.image.tag))
```

## Functions used in this repo

| Function | What it does | Example from the repo |
|---|---|---|
| `default` | use a fallback when the value is empty | `default .Chart.Name .Values.nameOverride` |
| `quote` | wrap in double quotes, so YAML keeps it a string | `{{ .Values.ingress.host \| quote }}` |
| `toString` | turn numbers and booleans into text | `{{ $value \| toString \| quote }}` |
| `trunc 63`, `trimSuffix "-"` | Kubernetes names may be at most 63 characters and must not end in `-` | `platform-lib.fullname` |
| `printf` | build a string | `printf "%s-%s" .Release.Name $name` |
| `contains` | substring test | `if contains $name .Release.Name` |
| `toYaml` | turn a map or list from values into YAML text | `toYaml .Values.resources` |
| `nindent N` | add a newline, then indent every line by N spaces | `toYaml .Values.resources \| nindent 12` |
| `toJson`, `sha256sum` | used together to fingerprint the config | `checksum/config` annotation |
| `omit` | copy a map without some keys | `omit . "path"` in the probe helper |
| `fromYaml` | turn YAML text back into a map | reading the `platform-lib.global` helper |
| `required` | stop with a message if the value is empty | `required "...image.tag is required" .Values.image.tag` |
| `fail` | stop rendering with a message | every rule in `_validate.tpl` |
| `int`, `gt` | convert and compare numbers | `gt (int .Values.replicaCount) 1` |
| `and`, `or`, `not`, `eq` | logic | `if and .Values.pdb.enabled (or ...)` |

## Control structures

```yaml
{{- if .Values.ingress.enabled }} ... {{- end }}     # only render when true
{{- with .Values.nodeSelector }}                      # render only if not empty, and set . to it
nodeSelector:
  {{- toYaml . | nindent 8 }}
{{- end }}
{{- range .Values.networkPolicy.allowNamespaces }}    # loop; . is each item
- namespaceSelector: ...{{ . }}
{{- end }}
```

Empty values count as false: `false`, `0`, `""`, an empty list and an empty map.

## Named templates: `define` and `include`

This is the heart of the library chart.

```yaml
{{- define "platform-lib.selectorLabels" -}}
app.kubernetes.io/name: {{ include "platform-lib.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
```

- `define "name"` creates a reusable block. Defining it outputs nothing.
- `include "name" ctx` runs the block with `ctx` as its `.` and returns the result **as a string**, which you can pipe on, for example into `nindent`.
- Names are global across a chart and all its dependencies, so they are prefixed with the chart name (`platform-lib.`) to avoid clashes.
- Files whose names start with `_` (like `_helpers.tpl`) are never rendered as objects. They are the natural home for `define` blocks.

There is also `template "name" ctx`, which does the same thing but cannot be piped. Prefer `include`.

### Why `platform-lib.global` returns YAML text

`include` always returns a string, never a map. To share the `global` values map between helpers, `platform-lib.global` returns it as YAML text, and the caller turns it back into a map:

```yaml
{{- $global := include "platform-lib.global" . | fromYaml -}}
{{- $registry := $global.imageRegistry | default .Values.image.registry -}}
```

## Indentation: the usual source of bugs

YAML is indentation-sensitive, and templates do not know where they are on the page. Two rules avoid most problems:

1. Put `{{- ... | nindent N }}` on its own line, where N is the column the content should start at.
2. Render and read the output (`helm template ...`) after every change.

```yaml
    spec:
      securityContext:
        {{- toYaml .Values.podSecurityContext | nindent 8 }}
```

## Try it

```bash
# See a helper's output by rendering one file
helm template demo charts/backend-api --show-only templates/service.yaml

# Break the indentation on purpose: in charts/platform-lib/templates/_deployment.tpl change the
# podSecurityContext line from "nindent 8" to "nindent 6", then:
make deps
helm template demo charts/backend-api --show-only templates/deployment.yaml | grep -n -A3 'securityContext:' | head -8
# runAsUser and fsGroup now sit beside securityContext instead of under it. Helm does not notice;
# the API server does:
helm template demo charts/backend-api --show-only templates/deployment.yaml | kubectl apply --dry-run=server -f -
# Put it back:
git checkout charts/platform-lib/templates/_deployment.tpl && make deps
```

## Check yourself

1. What is the difference between `.` and `$`?
2. Why does `include` work with `nindent` but `template` does not?
3. What would `{{ .Values.config.PORT }}` print if `PORT` is the number `8080`, and why does the ConfigMap template use `toString | quote`?
