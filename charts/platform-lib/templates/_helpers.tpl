{{/*
Naming and labels shared by every service chart.
*/}}

{{- define "platform-lib.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "platform-lib.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "platform-lib.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Global values set by an umbrella chart; empty when a service chart is installed on its own. */}}
{{- define "platform-lib.global" -}}
{{- toYaml (.Values.global | default dict) -}}
{{- end -}}

{{- define "platform-lib.selectorLabels" -}}
app.kubernetes.io/name: {{ include "platform-lib.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "platform-lib.labels" -}}
{{- $global := include "platform-lib.global" . | fromYaml -}}
helm.sh/chart: {{ include "platform-lib.chart" . }}
{{ include "platform-lib.selectorLabels" . }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | toString | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: {{ $global.partOf | default "platform" }}
{{- with $global.environment }}
environment: {{ . }}
{{- end }}
{{- end -}}

{{- define "platform-lib.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "platform-lib.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Pull secrets: the umbrella's global.imagePullSecrets (they go with global.imageRegistry)
plus the service's own, without duplicates, as a JSON list of names. The Secrets must already exist in the namespace;
the chart only names them, so credentials never pass through Helm values.
*/}}
{{- define "platform-lib.imagePullSecretNames" -}}
{{- $global := include "platform-lib.global" . | fromYaml -}}
{{- $names := list -}}
{{- range concat ($global.imagePullSecrets | default list) (.Values.imagePullSecrets | default list) -}}
{{- $names = append $names .name -}}
{{- end -}}
{{- toJson (uniq $names) -}}
{{- end -}}

{{/*
Image reference. A registry set globally by the umbrella chart wins over the chart's own.
Floating tags are refused: every release must be traceable to a pinned version or commit SHA.
*/}}
{{- define "platform-lib.image" -}}
{{- $global := include "platform-lib.global" . | fromYaml -}}
{{- $registry := $global.imageRegistry | default .Values.image.registry -}}
{{- $tag := required (printf "%s: image.tag is required" .Chart.Name) .Values.image.tag | toString -}}
{{- if eq $tag "latest" -}}
{{- fail (printf "%s: image.tag must not be \"latest\"; pin a version or commit SHA" .Chart.Name) -}}
{{- end -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry .Values.image.repository $tag -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}
{{- end -}}
