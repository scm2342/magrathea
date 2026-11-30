{{- define "magrathea-edge.name" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "magrathea-edge.labels" -}}
app.kubernetes.io/name: magrathea-edge
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}

{{- define "magrathea-edge.config" -}}
{{- $c := deepCopy .Values.config -}}
{{- $_ := set $c "listen" ":8080" -}}
{{- $_ := set $c "tls" (dict "mode" "proxy") -}}
{{- toYaml $c -}}
{{- end -}}
