{{/*
Expand the name of the chart.
*/}}
{{- define "rciam.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "rciam.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "rciam.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "rciam.labels" -}}
helm.sh/chart: {{ include "rciam.chart" . }}
app.kubernetes.io/name: {{ include "rciam.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: rciam
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Component selector labels
*/}}
{{- define "rciam.componentSelectorLabels" -}}
app.kubernetes.io/name: {{ include "rciam.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
Resolved secret names
*/}}
{{- define "rciam.serverSecretName" -}}
{{- if .Values.secrets.existingServerSecret }}
{{- .Values.secrets.existingServerSecret }}
{{- else }}
{{- printf "%s-runtime" (include "rciam.fullname" .) }}
{{- end }}
{{- end }}

{{- define "rciam.bffSecretName" -}}
{{- if .Values.secrets.existingBffSecret }}
{{- .Values.secrets.existingBffSecret }}
{{- else }}
{{- printf "%s-bff-runtime" (include "rciam.fullname" .) }}
{{- end }}
{{- end }}

{{/*
Resolved ServiceAccount names
*/}}
{{- define "rciam.serverServiceAccountName" -}}
{{- if .Values.server.serviceAccount.create }}
{{- default (printf "%s-server" (include "rciam.fullname" .)) .Values.server.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.server.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "rciam.bffServiceAccountName" -}}
{{- if .Values.bff.serviceAccount.create }}
{{- default (printf "%s-bff" (include "rciam.fullname" .)) .Values.bff.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.bff.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "rciam.mcpServiceAccountName" -}}
{{- if .Values.mcp.serviceAccount.create }}
{{- default (printf "%s-mcp" (include "rciam.fullname" .)) .Values.mcp.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.mcp.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "rciam.internalServerUrl" -}}
{{- if .Values.bff.config.rciamInternalUrl }}
{{- .Values.bff.config.rciamInternalUrl }}
{{- else }}
{{- printf "http://%s-server:%v" (include "rciam.fullname" .) .Values.server.service.port }}
{{- end }}
{{- end }}

{{- define "rciam.mcpInternalServerUrl" -}}
{{- if .Values.mcp.config.rciamUrl }}
{{- .Values.mcp.config.rciamUrl }}
{{- else }}
{{- printf "http://%s-server:%v" (include "rciam.fullname" .) .Values.server.service.port }}
{{- end }}
{{- end }}

{{- define "rciam.devDatabaseUrl" -}}
{{- if .Values.secrets.dev.databaseUrl -}}
{{- .Values.secrets.dev.databaseUrl -}}
{{- else -}}
{{- printf "postgres://%s:%s@%s-postgres:5432/%s" .Values.postgresql.local.user .Values.postgresql.local.password (include "rciam.fullname" .) .Values.postgresql.local.database -}}
{{- end -}}
{{- end }}

{{- define "rciam.devValkeyUrl" -}}
{{- if .Values.secrets.dev.auditValkeyUrl -}}
{{- .Values.secrets.dev.auditValkeyUrl -}}
{{- else -}}
{{- printf "redis://%s-valkey:6379" (include "rciam.fullname" .) -}}
{{- end -}}
{{- end }}

{{- define "rciam.devBffValkeyUrl" -}}
{{- if .Values.secrets.dev.bffValkeyUrl -}}
{{- .Values.secrets.dev.bffValkeyUrl -}}
{{- else -}}
{{- printf "redis://%s-valkey:6379" (include "rciam.fullname" .) -}}
{{- end -}}
{{- end }}

{{- define "rciam.smtpHost" -}}
{{- if .Values.server.config.email.smtp.host -}}
{{- .Values.server.config.email.smtp.host -}}
{{- else if .Values.mailpit.enabled -}}
{{- printf "%s-mailpit" (include "rciam.fullname" .) -}}
{{- else -}}
{{- "" -}}
{{- end -}}
{{- end }}

{{/*
Validate secret source and mutually exclusive data-plane configuration
*/}}
{{- define "rciam.validateSecrets" -}}
{{- if and .Values.openbao.enabled .Values.secrets.createDevSecrets }}
{{- fail "openbao.enabled and secrets.createDevSecrets cannot both be true." }}
{{- end }}
{{- if and (not .Values.openbao.enabled) (not .Values.secrets.createDevSecrets) (not .Values.secrets.existingServerSecret) }}
{{- fail "You must configure one of: openbao.enabled=true, secrets.existingServerSecret, or secrets.createDevSecrets=true (local dev only)." }}
{{- end }}
{{- if and .Values.bff.enabled (not .Values.openbao.enabled) (not .Values.secrets.createDevSecrets) (not .Values.secrets.existingBffSecret) }}
{{- fail "When bff.enabled=true and using existingServerSecret, you must also set secrets.existingBffSecret." }}
{{- end }}
{{- if and .Values.postgresql.local.enabled .Values.postgresql.cnpg.enabled }}
{{- fail "postgresql.local.enabled and postgresql.cnpg.enabled cannot both be true." }}
{{- end }}
{{- end }}
