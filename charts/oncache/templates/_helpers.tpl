{{- define "oncache.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "oncache.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "oncache.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "oncache.labels" -}}
app.kubernetes.io/name: {{ include "oncache.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "oncache.validateMetricsPortName" -}}
{{- $portName := .Values.metrics.serviceMonitor.port | toString -}}
{{- $validShape := regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $portName -}}
{{- $hasLetter := regexMatch "[a-z]" $portName -}}
{{- $hasAdjacentHyphen := regexMatch "--" $portName -}}
{{- if or (gt (len $portName) 15) (not $validShape) (not $hasLetter) $hasAdjacentHyphen -}}
{{- fail (printf "metrics.serviceMonitor.port %q must be a Kubernetes named port: 1-15 characters, lowercase letters/digits/hyphens, alphanumeric boundaries, at least one letter, and no adjacent hyphens" $portName) -}}
{{- end -}}
{{- end -}}

{{- define "oncache.validateMetricsPort" -}}
{{- include "oncache.validateMetricsPortName" . -}}
{{- $metricsPort := int .Values.metrics.port -}}
{{- if or (lt $metricsPort 1) (gt $metricsPort 65535) -}}
{{- fail (printf "metrics.port %v must be between 1 and 65535" .Values.metrics.port) -}}
{{- end -}}
{{- end -}}

{{- define "oncache.validateHTTPPort" -}}
{{- include "oncache.validateMetricsPort" . -}}
{{- $address := required "config.server.listenAddress is required" .Values.config.server.listenAddress | toString -}}
{{- $port := "" -}}
{{- if regexMatch "^\\[[^]]+\\]:[0-9]+$" $address -}}
{{- $port = regexFind "[0-9]+$" $address -}}
{{- else if regexMatch "^[^:]*:[0-9]+$" $address -}}
{{- $port = regexFind "[0-9]+$" $address -}}
{{- else -}}
{{- fail (printf "config.server.listenAddress %q must be a host:port address; bracket IPv6 addresses" $address) -}}
{{- end -}}
{{- if ne (atoi $port) (int .Values.metrics.port) -}}
{{- fail (printf "config.server.listenAddress port %s must match metrics.port %v" $port .Values.metrics.port) -}}
{{- end -}}
{{- end -}}

{{- define "oncache.validateObservability" -}}
{{- if and .Values.metrics.serviceMonitor.enabled (not .Values.metrics.enabled) -}}
{{- fail "metrics.serviceMonitor.enabled requires metrics.enabled=true" -}}
{{- end -}}
{{- if and .Values.metrics.serviceMonitor.enabled (not .Values.metrics.service.enabled) -}}
{{- fail "metrics.serviceMonitor.enabled requires metrics.service.enabled=true" -}}
{{- end -}}
{{- end -}}

{{- define "oncache.selectorLabels" -}}
app.kubernetes.io/name: {{ include "oncache.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "oncache.validateServiceAccountName" -}}
{{- if and (not .Values.rbac.create) (empty (trim .Values.rbac.serviceAccountName)) -}}
{{- fail "rbac.serviceAccountName is required when rbac.create=false" -}}
{{- end -}}
{{- end -}}

{{- define "oncache.serviceAccountName" -}}
{{- include "oncache.validateServiceAccountName" . -}}
{{- if .Values.rbac.create -}}
{{- default (include "oncache.fullname" .) .Values.rbac.serviceAccountName -}}
{{- else -}}
{{- trim .Values.rbac.serviceAccountName -}}
{{- end -}}
{{- end -}}
