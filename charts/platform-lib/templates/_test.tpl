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
      image: busybox:1.37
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
