{{/*
Template controls: rules every service must meet before anything renders.
The values schema catches most mistakes; these checks cover rules that need logic.
*/}}
{{- define "platform-lib.validate" -}}
{{- $name := .Chart.Name -}}
{{- $limits := .Values.resources.limits | default dict -}}
{{- $requests := .Values.resources.requests | default dict -}}
{{- if not (and $limits.cpu $limits.memory) -}}
{{- fail (printf "%s: resources.limits.cpu and resources.limits.memory are required" $name) -}}
{{- end -}}
{{- if not (and $requests.cpu $requests.memory) -}}
{{- fail (printf "%s: resources.requests.cpu and resources.requests.memory are required" $name) -}}
{{- end -}}
{{- if not .Values.podSecurityContext.runAsNonRoot -}}
{{- fail (printf "%s: podSecurityContext.runAsNonRoot must be true" $name) -}}
{{- end -}}
{{- if .Values.securityContext.allowPrivilegeEscalation -}}
{{- fail (printf "%s: securityContext.allowPrivilegeEscalation must be false" $name) -}}
{{- end -}}
{{- if .Values.securityContext.privileged -}}
{{- fail (printf "%s: privileged containers are not allowed" $name) -}}
{{- end -}}
{{- if and .Values.externalSecret.enabled .Values.existingSecret -}}
{{- fail (printf "%s: set either externalSecret or existingSecret, not both" $name) -}}
{{- end -}}
{{- if and .Values.externalSecret.enabled (not .Values.externalSecret.key) -}}
{{- fail (printf "%s: externalSecret.key is required when externalSecret is enabled (the path in the secret store)" $name) -}}
{{- end -}}
{{- if and .Values.ingress.enabled (not .Values.ingress.tls.secretName) -}}
{{- fail (printf "%s: ingress.tls.secretName is required when ingress is enabled (no plain-HTTP ingress)" $name) -}}
{{- end -}}
{{- if and .Values.autoscaling.enabled (gt (int .Values.autoscaling.minReplicas) (int .Values.autoscaling.maxReplicas)) -}}
{{- fail (printf "%s: autoscaling.minReplicas cannot exceed maxReplicas" $name) -}}
{{- end -}}
{{- end -}}
