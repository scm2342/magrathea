{{- define "magrathea-k8s.name" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "magrathea-k8s.labels" -}}
app.kubernetes.io/name: magrathea-k8s
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}

{{- define "magrathea-k8s.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end -}}

{{- define "magrathea-k8s.config" -}}
{{- $m := .Values.magrathea -}}
network:
  id: {{ $m.network.id | quote }}
  fingerprint: {{ $m.network.fingerprint | quote }}
  endpoints:
    {{- toYaml $m.network.endpoints | nindent 4 }}
  pins:
    {{- toYaml $m.network.pins | nindent 4 }}
cluster: {{ $m.cluster | quote }}
{{- with .Values.namespaces }}
namespaces:
  {{- toYaml . | nindent 2 }}
{{- end }}
gateway:
  api: {{ .Values.gatewayAPI.enabled }}
  name_label: {{ .Values.gatewayAPI.labels.name | quote }}
  namespace_label: {{ .Values.gatewayAPI.labels.namespace | quote }}
proxy:
  image: {{ include "magrathea-k8s.image" . | quote }}
  image_pull_policy: {{ .Values.image.pullPolicy }}
  resources:
    {{- toYaml .Values.proxyResources | nindent 4 }}
{{- end -}}
