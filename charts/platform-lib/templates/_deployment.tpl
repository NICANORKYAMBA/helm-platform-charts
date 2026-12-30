{{- define "platform-lib.probe" -}}
httpGet:
  path: {{ .path }}
  port: http
{{- toYaml (omit . "path") | nindent 0 }}
{{- end -}}

{{- define "platform-lib.deployment" -}}
{{- include "platform-lib.validate" . -}}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "platform-lib.fullname" . }}
  labels:
    {{- include "platform-lib.labels" . | nindent 4 }}
spec:
  {{- if not .Values.autoscaling.enabled }}
  replicas: {{ .Values.replicaCount }}
  {{- end }}
  revisionHistoryLimit: 5
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 0
      maxSurge: 1
  selector:
    matchLabels:
      {{- include "platform-lib.selectorLabels" . | nindent 6 }}
  template:
    metadata:
      labels:
        {{- include "platform-lib.labels" . | nindent 8 }}
      annotations:
        # Changing config rolls the pods, so they never run with stale settings
        checksum/config: {{ toJson .Values.config | sha256sum }}
        {{- with .Values.podAnnotations }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
    spec:
      serviceAccountName: {{ include "platform-lib.serviceAccountName" . }}
      automountServiceAccountToken: {{ .Values.serviceAccount.automountToken }}
      {{- with include "platform-lib.imagePullSecretNames" . | fromJsonArray }}
      imagePullSecrets:
        {{- range . }}
        - name: {{ . }}
        {{- end }}
      {{- end }}
      securityContext:
        {{- toYaml .Values.podSecurityContext | nindent 8 }}
      {{- if .Values.topologySpread.enabled }}
      topologySpreadConstraints:
        {{- /* Replicas on different nodes, enforced (docs/19, finding 13). nodeTaintsPolicy Honor leaves
        tainted nodes (cordoned, unreachable, out-of-service) out of the count, so a dead node doesn't
        keep the replacement Pending. matchLabelKeys spreads each rollout's new pods on their own. */}}
        - maxSkew: 1
          topologyKey: kubernetes.io/hostname
          whenUnsatisfiable: {{ .Values.topologySpread.whenUnsatisfiable | default "DoNotSchedule" }}
          nodeTaintsPolicy: Honor
          matchLabelKeys: [pod-template-hash]
          labelSelector:
            matchLabels:
              {{- include "platform-lib.selectorLabels" . | nindent 14 }}
      {{- end }}
      containers:
        - name: {{ .Chart.Name }}
          image: {{ include "platform-lib.image" . | quote }}
          imagePullPolicy: {{ .Values.image.pullPolicy }}
          ports:
            - name: http
              containerPort: {{ .Values.containerPort }}
              protocol: TCP
          {{- $secret := include "platform-lib.secretName" . }}
          {{- if or .Values.config $secret }}
          envFrom:
            {{- if .Values.config }}
            - configMapRef:
                name: {{ include "platform-lib.fullname" . }}
            {{- end }}
            {{- if $secret }}
            # Secrets are never stored in chart values; they come from a Secret created by the secrets platform
            - secretRef:
                name: {{ $secret }}
            {{- end }}
          {{- end }}
          {{- with .Values.env }}
          env:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          startupProbe:
            {{- include "platform-lib.probe" .Values.probes.startup | nindent 12 }}
          livenessProbe:
            {{- include "platform-lib.probe" .Values.probes.liveness | nindent 12 }}
          readinessProbe:
            {{- include "platform-lib.probe" .Values.probes.readiness | nindent 12 }}
          resources:
            {{- toYaml .Values.resources | nindent 12 }}
          securityContext:
            {{- toYaml .Values.securityContext | nindent 12 }}
          volumeMounts:
            # Writable scratch space, so the root filesystem can stay read-only
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: tmp
          emptyDir:
            sizeLimit: 64Mi
      {{- with .Values.nodeSelector }}
      nodeSelector:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with .Values.tolerations }}
      tolerations:
        {{- toYaml . | nindent 8 }}
      {{- end }}
{{- end -}}
