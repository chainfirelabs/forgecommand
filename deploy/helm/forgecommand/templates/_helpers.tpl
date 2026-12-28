{{- define "forgecommand.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "forgecommand.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "forgecommand.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "forgecommand.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "forgecommand.selectorLabels" -}}
app.kubernetes.io/name: {{ include "forgecommand.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Registry/repository:tag@digest.  A digest pins the image; the tag stays for readability. */}}
{{- define "forgecommand.image" -}}
{{- $repository := .Values.image.repository -}}
{{- if .Values.image.registry -}}{{- $repository = printf "%s/%s" (trimSuffix "/" .Values.image.registry) .Values.image.repository -}}{{- end -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- if .Values.image.digest -}}
{{- printf "%s:%s@%s" $repository $tag .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "forgecommand.containerSecurityContext" -}}
allowPrivilegeEscalation: false
privileged: false
readOnlyRootFilesystem: true
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
capabilities:
  drop:
    - ALL
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "forgecommand.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "forgecommand.healthExec" -}}
exec:
  command: ["forgecommand", "--root", "/var/lib/forgecommand", "health", "--probe", "--require-controller"]
{{- end -}}

{{/* PVC name created by the StatefulSet's volumeClaimTemplate for ordinal 0. */}}
{{- define "forgecommand.stateClaim" -}}
{{- printf "state-%s-0" (include "forgecommand.fullname" .) -}}
{{- end -}}

{{/* Name of the claim that holds the project checkouts: projects.existingClaim, or this release's own standalone claim (templates/projects-pvc.yaml). */}}
{{- define "forgecommand.projectsClaim" -}}
{{- if .Values.projects.existingClaim -}}
{{- .Values.projects.existingClaim -}}
{{- else -}}
{{- printf "%s-projects" (include "forgecommand.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/* Does the controller call the Kubernetes API?  Only with the Job fallback for checks or with agents as pods; otherwise it holds no token. */}}
{{- define "forgecommand.callsKubernetes" -}}
{{- if or .Values.verification.jobFallback.enabled .Values.kubernetesWorkers.enabled -}}true{{- end -}}
{{- end -}}

{{/* Name of the ServiceAccount the controller pod runs as: a dedicated account only when it calls the Kubernetes API (the check launcher keeps its name when the Job fallback is on). */}}
{{- define "forgecommand.controllerServiceAccount" -}}
{{- if .Values.verification.jobFallback.enabled -}}
{{- printf "%s-check-launcher" (include "forgecommand.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- else if .Values.kubernetesWorkers.enabled -}}
{{- printf "%s-pod-launcher" (include "forgecommand.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- include "forgecommand.fullname" . -}}
{{- end -}}
{{- end -}}

{{/* The namespace the worker pods run in: kubernetesWorkers.namespace, or this release's namespace. */}}
{{- define "forgecommand.workersNamespace" -}}
{{- default .Release.Namespace .Values.kubernetesWorkers.namespace -}}
{{- end -}}

{{/* Name of the Role (and RoleBinding) for agents as pods. */}}
{{- define "forgecommand.workersRole" -}}
{{- printf "%s-pods" (include "forgecommand.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Name label of the check pods (the Job fallback).  Kept apart from the controller's selector labels so no controller policy selects them. */}}
{{- define "forgecommand.checkName" -}}
{{- printf "%s-check" (include "forgecommand.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* JSON the controller reads (FORGECOMMAND_CHECK_JOBS_CONFIG) to create one Job per check. */}}
{{- define "forgecommand.checkJobsConfig" -}}
{{- $job := .Values.verification.jobFallback -}}
{{- $effective := default (include "forgecommand.image" .) $job.image -}}
{{- if not (regexMatch "^[^@[:space:]]+@sha256:[0-9a-f]{64}$" (toString $effective)) -}}
{{- fail "verification.jobFallback.enabled requires a digest-pinned check image: set image.digest (the sha256 digest of the image you approved), or set verification.jobFallback.image to an image ending in @sha256:<64 hex>. A tag can be moved to different files, so the check Jobs would be refused." -}}
{{- end -}}
{{- $secrets := list -}}
{{- range .Values.imagePullSecrets }}{{- $secrets = append $secrets .name }}{{- end -}}
{{- dict "image" $effective "pullPolicy" .Values.image.pullPolicy "claim" (include "forgecommand.stateClaim" .) "stateMount" "/var/lib/forgecommand" "instance" .Release.Name "name" (include "forgecommand.checkName" .) "selectorLabels" (include "forgecommand.selectorLabels" . | fromYaml) "resources" $job.resources "maxSeconds" (int $job.maxSeconds) "tmpSize" $job.tmpSize "pullSecrets" $secrets | toJson -}}
{{- end -}}

{{/* Security context of the controller container: the standard restricted context, plus the check-sandbox profile when one is set. */}}
{{- define "forgecommand.controllerSecurityContext" -}}
{{- $profile := .Values.security.checkSandbox.profile -}}
allowPrivilegeEscalation: false
privileged: false
readOnlyRootFilesystem: true
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
capabilities:
  drop:
    - ALL
{{- if $profile }}
procMount: Unmasked
seccompProfile:
  type: Localhost
  localhostProfile: {{ $profile | quote }}
{{- with .Values.security.checkSandbox.appArmorProfile }}
appArmorProfile:
  type: Localhost
  localhostProfile: {{ . | quote }}
{{- end }}
{{- else }}
seccompProfile:
  type: RuntimeDefault
{{- end }}
{{- end -}}

{{/* Is an extra certificate authority to be trusted?  Off unless trust.extraCertificates.existingSecret is set. */}}
{{- define "forgecommand.extraCertificates" -}}
{{- if .Values.trust.extraCertificates.existingSecret -}}true{{- end -}}
{{- end -}}

{{/* Where the combined trust file (the image's system authorities plus the extra one) is written by the init container and read by the controller. */}}
{{- define "forgecommand.trustBundlePath" -}}
/var/run/forgecommand/trust/ca-bundle.crt
{{- end -}}
