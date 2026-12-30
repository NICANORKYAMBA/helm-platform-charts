{{/*
Monitoring (docs/17). A service says THAT it wants to be scraped and WHAT its objectives are;
the platform's Prometheus (cluster/monitoring) finds the ServiceMonitor and PrometheusRule in any
namespace. Both kinds come from the Prometheus Operator, so monitoring.enabled needs its CRDs.
*/}}

{{/* Requests that count towards the SLOs: probes and scrapes are the platform talking to itself */}}
{{- define "platform-lib.sloSelector" -}}
namespace="{{ .Release.Namespace }}",service="{{ include "platform-lib.fullname" . }}",route!~"/health|/ready|/metrics"
{{- end -}}

{{- define "platform-lib.servicemonitor" -}}
{{- if dig "enabled" false (.Values.monitoring | default dict) }}
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: {{ include "platform-lib.fullname" . }}
  labels:
    {{- include "platform-lib.labels" . | nindent 4 }}
spec:
  selector:
    matchLabels:
      {{- include "platform-lib.selectorLabels" . | nindent 6 }}
  endpoints:
    - port: http
      path: {{ .Values.monitoring.path }}
      interval: {{ .Values.monitoring.interval }}
{{- end }}
{{- end -}}

{{/*
SLO rules, following the multiwindow, multi-burn-rate method of the Google SRE Workbook
(chapter 5, "Alerting on SLOs"). For each SLO:
  - recording rules: the share of bad requests over 5m ... 3d windows (slo:sli_error:ratio_rate<window>),
    labelled with slo, service AND namespace: the same release name in two namespaces must not
    write the same series;
  - a page when the error budget burns fast: 14.4x over 1h (2% of a 30-day budget in an hour)
    or 6x over 6h, each confirmed by a short window so the alert stops soon after the problem does;
  - a ticket when it burns slowly: 3x over 1d, or 1x over 3d.
The budget is 1 - objective, so the thresholds stay readable in PromQL: 14.4 * (1 - 99.5 / 100).
*/}}
{{- define "platform-lib.prometheusrule" -}}
{{- $mon := .Values.monitoring | default dict }}
{{- if and (dig "enabled" false $mon) (dig "slo" "enabled" false $mon) }}
{{- $name := include "platform-lib.fullname" . }}
{{- $sel := include "platform-lib.sloSelector" . }}
{{- $slo := .Values.monitoring.slo }}
{{- /* percentages stay as written; PromQL divides (Helm's floats would print 0.9990000000000001) */}}
{{- $objectives := dict "availability" $slo.availability "latency" $slo.latency.target }}
{{- $windows := list "5m" "30m" "1h" "2h" "6h" "1d" "3d" }}
{{- $ns := .Release.Namespace }}
{{- /* Prometheus 3 stores le="1" as le="1.0", so whole numbers need the ".0" to match */}}
{{- $le := toString $slo.latency.threshold }}
{{- if not (contains "." $le) }}{{ $le = printf "%s.0" $le }}{{ end }}
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: {{ $name }}-slo
  labels:
    {{- include "platform-lib.labels" . | nindent 4 }}
spec:
  groups:
    - name: {{ $name }}-slo-recording
      rules:
        {{- range $w := $windows }}
        # availability: share of requests answered with a 5xx.
        # "or vector(0)": until the first 5xx there is no 5xx series at all, and without it
        # the ratio would vanish (no data) instead of reading 0.
        - record: slo:sli_error:ratio_rate{{ $w }}
          expr: |
            (sum(rate(http_requests_total{ {{- $sel }},code=~"5.."}[{{ $w }}])) or vector(0))
            /
            sum(rate(http_requests_total{ {{- $sel }}}[{{ $w }}]))
          labels: {slo: availability, service: {{ $name }}, namespace: {{ $ns }}}
        # latency: share of requests slower than the threshold (a histogram bucket boundary)
        - record: slo:sli_error:ratio_rate{{ $w }}
          expr: |
            1 - (
              sum(rate(http_request_duration_seconds_bucket{ {{- $sel }},le="{{ $le }}"}[{{ $w }}]))
              /
              sum(rate(http_request_duration_seconds_count{ {{- $sel }}}[{{ $w }}]))
            )
          labels: {slo: latency, service: {{ $name }}, namespace: {{ $ns }}}
        {{- end }}
        {{- range $s, $objective := $objectives }}
        - record: slo:objective:ratio
          expr: vector({{ $objective }} / 100)
          labels: {slo: {{ $s }}, service: {{ $name }}, namespace: {{ $ns }}}
        {{- end }}
    - name: {{ $name }}-slo-alerts
      rules:
        {{- range $s, $objective := $objectives }}
        {{- $budget := printf "(1 - %v / 100)" $objective }}
        {{- $m := printf "slo:sli_error:ratio_rate%%s{slo=\"%s\",service=\"%s\",namespace=\"%s\"}" $s $name $ns }}
        - alert: SLOErrorBudgetBurnFast
          expr: |
            (
              {{ printf $m "1h" }} > (14.4 * {{ $budget }})
              and
              {{ printf $m "5m" }} > (14.4 * {{ $budget }})
            )
            or
            (
              {{ printf $m "6h" }} > (6 * {{ $budget }})
              and
              {{ printf $m "30m" }} > (6 * {{ $budget }})
            )
          for: 2m
          labels: {severity: critical, slo: {{ $s }}, service: {{ $name }}, namespace: {{ $ns }}}
          annotations:
            summary: "{{ $name }} is burning its {{ $s }} error budget fast"
            description: >-
              At this rate the 30-day {{ $s }} budget ({{ $objective }}% objective) is gone in 5 days or less (14.4x: about 2 days).
              Page the on-call engineer.
            runbook_url: https://github.com/NICANORKYAMBA/helm-platform-charts/blob/main/docs/17-observability-and-slos.md#runbook-slo-burn
        - alert: SLOErrorBudgetBurnSlow
          expr: |
            (
              {{ printf $m "1d" }} > (3 * {{ $budget }})
              and
              {{ printf $m "2h" }} > (3 * {{ $budget }})
            )
            or
            (
              {{ printf $m "3d" }} > (1 * {{ $budget }})
              and
              {{ printf $m "6h" }} > (1 * {{ $budget }})
            )
          for: 15m
          labels: {severity: warning, slo: {{ $s }}, service: {{ $name }}, namespace: {{ $ns }}}
          annotations:
            summary: "{{ $name }} is using its {{ $s }} error budget faster than it earns it"
            description: >-
              The 30-day {{ $s }} budget ({{ $objective }}% objective) will run out before the month ends.
              Open a ticket; this is not an emergency.
            runbook_url: https://github.com/NICANORKYAMBA/helm-platform-charts/blob/main/docs/17-observability-and-slos.md#runbook-slo-burn
        {{- end }}
{{- end }}
{{- end -}}
