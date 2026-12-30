{{/*
ExternalSecret: the service says WHICH secrets it needs (a path in the secret store); the platform
team's SecretStore says WHERE they come from and with which identity (gitops/secret-stores.yaml).
External Secrets Operator creates a Secret with the same name as the service, and the Deployment
loads every key from it as an environment variable. Secret values never appear in values or git.
*/}}
{{- define "platform-lib.externalsecret" -}}
{{- if .Values.externalSecret.enabled }}
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: {{ include "platform-lib.fullname" . }}
  labels:
    {{- include "platform-lib.labels" . | nindent 4 }}
spec:
  refreshInterval: {{ .Values.externalSecret.refreshInterval }}
  secretStoreRef:
    kind: SecretStore
    name: {{ .Values.externalSecret.secretStore }}
  target:
    name: {{ include "platform-lib.fullname" . }}
    creationPolicy: Owner      # the Secret is deleted with the ExternalSecret
  dataFrom:
    - extract:
        key: {{ .Values.externalSecret.key }}
{{- end }}
{{- end -}}

{{/* The Secret the Deployment loads: the ExternalSecret's target, or an existing Secret. */}}
{{- define "platform-lib.secretName" -}}
{{- if .Values.externalSecret.enabled -}}
{{- include "platform-lib.fullname" . -}}
{{- else -}}
{{- .Values.existingSecret -}}
{{- end -}}
{{- end -}}
