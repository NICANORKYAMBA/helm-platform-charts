{{/* helm test: call the service over HTTP and check the response, as proof the release works */}}
{{- define "platform-lib.test" -}}
apiVersion: v1
kind: Pod
metadata:
  name: {{ include "platform-lib.fullname" . }}-test-http
  labels:
    {{- include "platform-lib.labels" . | nindent 4 }}
  annotations:
    helm.sh/hook: test
    helm.sh/hook-delete-policy: before-hook-creation,hook-succeeded
    # Checkov skips for this pod only (docs/21): a pod that runs one wget and exits has nothing
    # for a probe to check, and Kubernetes would restart it, not report it, if one failed.
    checkov.io/skip1: CKV_K8S_8=one-shot helm test pod, exits in seconds
    checkov.io/skip2: CKV_K8S_9=one-shot helm test pod, exits in seconds
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: http-check
      # pinned by digest: the tag can be re-pushed (docs/13). Update both together.
      image: busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028
      command: ["sh", "-c"]
      args:
        - >-
          wget -qO- -T 5 http://{{ include "platform-lib.fullname" . }}:{{ .Values.service.port }}{{ .Values.tests.path }}
          | grep -qw {{ .Values.tests.expect | quote }}
          && echo "PASS: {{ .Values.tests.path }} returned {{ .Values.tests.expect }}"
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      resources:
        requests: {cpu: 10m, memory: 16Mi}
        limits: {cpu: 50m, memory: 32Mi}
{{- end -}}
